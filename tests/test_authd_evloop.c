/*
 * V4-8a: the daemon's transport skeleton -- config, frame reassembly, the
 * poll() event loop and its slot pool.
 *
 * Two habits from earlier steps are deliberate here:
 *
 *  - Every deadline check carries a LOWER BOUND. Asserting only "the peer was
 *    closed after N ms" is satisfied by a daemon that closes everything
 *    instantly, so each one first proves the connection is still alive one
 *    millisecond BEFORE its deadline. Time is an argument to
 *    evloop_run_once(), so this is exact rather than wall-clock flaky.
 *  - The log-hygiene check has a PRESENT CANARY. It first proves the canary is
 *    observable in the daemon's own output, then proves the secret never is --
 *    otherwise "nothing leaked" could be true because nothing was logged.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>

#include <sodium.h>

#include "authd_config.h"
#include "authd_conn.h"
#include "conn_io.h"
#include "evloop.h"
#include "listener.h"
#include "authd_log.h"
#include "memlock.h"
#include "fdlimit.h"
#include "ratelimit.h"
#include "authd_clock.h"

static int g_fail = 0;
static int g_checks = 0;

static void check(int ok, const char *what)
{
    g_checks++;
    if (!ok) {
        printf("FAIL: %s\n", what);
        g_fail = 1;
    }
}
#define CHECK(c, what) check((c) ? 1 : 0, (what))

/* ------------------------------------------------------------------ config */

static authd_config_status_t parse_str(const char *s, authd_config_t *cfg, size_t *line)
{
    return authd_config_parse((const uint8_t *)s, strlen(s), cfg, line);
}

#define BASE "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = sid\nlisten_port = 9\n"

static void test_config(void)
{
    authd_config_t cfg;
    size_t line = 0;

    CHECK(parse_str(BASE, &cfg, &line) == AUTHD_CFG_OK, "cfg: a minimal valid config parses");
    CHECK(strcmp(cfg.store_path, "/s") == 0 && strcmp(cfg.key_path, "/k") == 0 &&
          cfg.server_id_len == 3 && memcmp(cfg.server_id, "sid", 3) == 0 && cfg.listen_port == 9,
          "cfg: values land in the right fields");
    CHECK(cfg.max_slots == 256u && cfg.handshake_timeout_ms == 10000u &&
          cfg.idle_timeout_ms == 60000u && cfg.pad_bucket == 256u,
          "cfg: documented defaults apply to the optional keys");

    /* F336: a store or a socket directly under the root. Its directory is
     * "/", which exists; it was refused as "its directory does not exist".
     * /bin/sh stands in for the two files that must be regular files. */
    { char detail[AUTHD_CONFIG_DETAIL_MAX];
      CHECK(parse_str("store_path = /x.sqlite3\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\n"
                      "server_id = sid\nlisten_unix = /p.sock\nproxy_uids = 1\nsite_socket = /s.sock\nsite_uids = 1\n",
                      &cfg, &line) == AUTHD_CFG_OK &&
            authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_OK,
            "cfg: a store and sockets directly under / are accepted: their directory is the root");
      CHECK(parse_str("store_path = /no-such-dir-zz/x.sqlite3\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\n"
                      "server_id = sid\nlisten_port = 9\n", &cfg, &line) == AUTHD_CFG_OK &&
            authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_VALUE &&
            strstr(detail, "its directory does not exist") != NULL,
            "cfg: a store in a directory that is not there is still refused, by name (the canary)");
      CHECK(parse_str("store_path = /x.sqlite3\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\n"
                      "server_id = sid\nlisten_unix = /no-such-dir-zz/p.sock\nproxy_uids = 1\n", &cfg, &line) == AUTHD_CFG_OK &&
            authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_VALUE,
            "cfg: a socket in a directory that is not there is still refused (the canary)");
      /* V4-276 (F444): a file this user cannot reach is not a file that is
       * not there. A directory of mode 0 holds the key; for root the mode
       * changes nothing, so the check is made only for anyone else. */
      { char dd[160], kk[200];
        const char *tmp = getenv("TMPDIR");
        (void)snprintf(dd, sizeof dd, "%s/closed-444-XXXXXX", (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
        if (mkdtemp(dd) != NULL) { (void)rmdir(dd); }
        (void)snprintf(kk, sizeof kk, "%s/server.ek", dd);
        FILE *kf = NULL;
        if (mkdir(dd, 0700) == 0 && (kf = fopen(kk, "w")) != NULL) { (void)fclose(kf); }
        char conf[600];
        (void)snprintf(conf, sizeof conf, "store_path = /x.sqlite3\nkey_path = %s\nkey_passphrase_file = /bin/sh\n"
                       "server_id = sid\nlisten_port = 9\n", kk);
        const int parsed = parse_str(conf, &cfg, &line) == AUTHD_CFG_OK;
        (void)chmod(dd, 0);
        const authd_config_status_t cs = authd_config_check_paths(&cfg, detail, sizeof detail);
        if (geteuid() != 0) {
            CHECK(parsed && cs == AUTHD_CFG_ERR_VALUE && strstr(detail, "permission denied") != NULL &&
                  strstr(detail, "does not exist") == NULL,
                  "cfg: a key this user cannot reach is reported as permission denied, not as missing (F444)");
        }
        (void)chmod(dd, 0700); (void)unlink(kk); (void)rmdir(dd); }
      /* F400: a socket path where something that is not a socket already is. */
      CHECK(parse_str("store_path = /x.sqlite3\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\n"
                      "server_id = sid\nlisten_port = 9\nsite_socket = /bin/sh\nsite_uids = 1\n", &cfg, &line) == AUTHD_CFG_OK &&
            authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_OK &&
            authd_config_check_store(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_VALUE &&
            strstr(detail, "site_socket") != NULL && strstr(detail, "not a socket is already there") != NULL,
            "cfg: a socket path that names an existing regular file is refused by --check-config's check, by key (F400)");
      CHECK(parse_str("store_path = /x.sqlite3\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\n"
                      "server_id = sid\nlisten_unix = /usr\nproxy_uids = 1\n", &cfg, &line) == AUTHD_CFG_OK &&
            authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_OK &&
            authd_config_check_store(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_VALUE &&
            strstr(detail, "not a socket is already there") != NULL,
            "cfg: a socket path that names an existing directory is refused by --check-config's check (F400)"); }

    /* V4-251, F362 and F363: what the path checks said "is valid" of and the
     * start then could not use. A scratch directory holds a directory, an
     * empty file, a file that begins as an SQLite database does, and a
     * symlink to itself. */
    { char detail[AUTHD_CONFIG_DETAIL_MAX], d[128], text[1024];
      (void)snprintf(d, sizeof d, "/tmp/authd-cfgpaths-XXXXXX");
      const int have = (mkdtemp(d) != NULL);
      CHECK(have, "cfg: scratch directory for the path checks");
      if (have) {
          char sub[160], empty[160], db[160], link[160];
          (void)snprintf(sub, sizeof sub, "%s/adir", d);
          (void)snprintf(empty, sizeof empty, "%s/empty.sqlite3", d);
          (void)snprintf(db, sizeof db, "%s/real.sqlite3", d);
          (void)snprintf(link, sizeof link, "%s/alias", d);
          int made = (mkdir(sub, 0700) == 0) && (symlink(d, link) == 0);
          FILE *f = fopen(empty, "w");
          made = made && f != NULL && fclose(f) == 0;
          f = fopen(db, "w");
          made = made && f != NULL && fwrite("SQLite format 3\0rest of a header", 1u, 32u, f) == 32u && fclose(f) == 0;
          /* Not /bin/sh, which this used until V4-348: on Ubuntu that is a
           * symbolic link, and since V4-347 a link is refused before its
           * contents are looked at (the six Linux jobs of that step's CI). */
          char junk[160];
          (void)snprintf(junk, sizeof junk, "%s/not-a-database", d);
          f = fopen(junk, "w");
          made = made && f != NULL && fwrite("#!/bin/sh\nexit 0\n# sixteen bytes and more\n", 1u, 42u, f) == 42u && fclose(f) == 0;
          CHECK(made, "cfg: the scratch files are made");
#define PATHS(store, extra) \
          ((void)snprintf(text, sizeof text, "store_path = %s\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\n" \
                          "server_id = sid\n" extra, store), \
           parse_str(text, &cfg, &line) == AUTHD_CFG_OK ? authd_config_check_paths(&cfg, detail, sizeof detail) \
                                                        : AUTHD_CFG_ERR_SYNTAX)
#define STORE_CHECK(store) \
          (PATHS(store, "listen_port = 9\n") == AUTHD_CFG_OK ? authd_config_check_store(&cfg, detail, sizeof detail) \
                                                             : AUTHD_CFG_ERR_SYNTAX)
          CHECK(STORE_CHECK(sub) == AUTHD_CFG_ERR_VALUE && strstr(detail, "is not a regular file") != NULL,
                "cfg: a store_path that names a directory is refused by --check-config's store check (F362)");
          CHECK(STORE_CHECK(junk) == AUTHD_CFG_ERR_VALUE &&
                    strstr(detail, "is not a store (not an SQLite database)") != NULL,
                "cfg: a store_path that names a file which is not a database is refused by the store check (F362)");
          const int empty_ok = STORE_CHECK(empty) == AUTHD_CFG_OK;
          char absent[160];
          (void)snprintf(absent, sizeof absent, "%s/not-there.sqlite3", d);
          CHECK(empty_ok && STORE_CHECK(db) == AUTHD_CFG_OK && STORE_CHECK(absent) == AUTHD_CFG_OK,
                "cfg: an empty file, a file with a database's first bytes and no file at all pass the store check (the controls)");
          /* V4-347 (F704): what the start refuses since V4-345. To a store
           * that is there, and to nothing. */
          { char lk[176], lk2[176];
            (void)snprintf(lk, sizeof lk, "%s/link.sqlite3", d);
            (void)snprintf(lk2, sizeof lk2, "%s/dangling.sqlite3", d);
            (void)unlink(lk); (void)unlink(lk2);
            const int linked = symlink(db, lk) == 0 && symlink("no-such-target", lk2) == 0;
            const authd_config_status_t a = STORE_CHECK(lk);
            const int said = strstr(detail, "is a symbolic link; name the file itself") != NULL;
            const authd_config_status_t b = STORE_CHECK(lk2);
            CHECK(linked && a == AUTHD_CFG_ERR_VALUE && said && b == AUTHD_CFG_ERR_VALUE &&
                      strstr(detail, "is a symbolic link") != NULL,
                  "cfg: a store_path that is a symbolic link, to a store or to nothing, is refused by the store check (F704)");
            (void)unlink(lk); (void)unlink(lk2); }
          CHECK(PATHS("/bin/sh", "listen_port = 9\n") == AUTHD_CFG_OK,
                "cfg: and the path check the start runs does not ask it: the start reports its store itself, exit 1 (F126)");
#undef STORE_CHECK

          char two[512];
          (void)snprintf(two, sizeof two, "listen_unix = %s/p.sock\nproxy_uids = 1\nsite_socket = %s/./p.sock\nsite_uids = 1\n", d, d);
          (void)snprintf(text, sizeof text, "store_path = %s\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\nserver_id = sid\n%s", db, two);
          CHECK(parse_str(text, &cfg, &line) == AUTHD_CFG_OK &&
                    authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_PATH_CLASH &&
                    strstr(detail, "is the same socket as listen_unix") != NULL,
                "cfg: one socket under two spellings (d/p.sock, d/./p.sock) is a collision at the path check (F363)");
          (void)snprintf(two, sizeof two, "site_socket = %s/s.sock\nsite_uids = 1\nadmin_socket = %s/s.sock\nlisten_port = 9\n", d, link);
          (void)snprintf(text, sizeof text, "store_path = %s\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\nserver_id = sid\n%s", db, two);
          CHECK(parse_str(text, &cfg, &line) == AUTHD_CFG_OK &&
                    authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_PATH_CLASH &&
                    strstr(detail, "is the same socket as site_socket") != NULL,
                "cfg: one socket reached through a symlinked directory is a collision too (F363)");
          (void)snprintf(two, sizeof two, "listen_unix = %s/p.sock\nproxy_uids = 1\nadmin_socket = %s/./p.sock\n", d, d);
          (void)snprintf(text, sizeof text, "store_path = %s\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\nserver_id = sid\n%s", db, two);
          CHECK(parse_str(text, &cfg, &line) == AUTHD_CFG_OK &&
                    authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_ERR_PATH_CLASH &&
                    strstr(detail, "admin_socket") != NULL && strstr(detail, "is the same socket as listen_unix") != NULL,
                "cfg: and the admin socket against the protocol socket (F363)");
          (void)snprintf(two, sizeof two, "listen_unix = %s/p.sock\nproxy_uids = 1\nsite_socket = %s/p.sock\nsite_uids = 1\nadmin_socket = %s/a.sock\n", d, sub, d);
          (void)snprintf(text, sizeof text, "store_path = %s\nkey_path = /bin/sh\nkey_passphrase_file = /bin/sh\nserver_id = sid\n%s", db, two);
          CHECK(parse_str(text, &cfg, &line) == AUTHD_CFG_OK &&
                    authd_config_check_paths(&cfg, detail, sizeof detail) == AUTHD_CFG_OK,
                "cfg: the same name in two directories, and two names in one, are three sockets (the control)");
#undef PATHS
          (void)unlink(empty); (void)unlink(db); (void)unlink(link); (void)rmdir(sub); (void)rmdir(d);
      } }

    /* strictness */
    CHECK(parse_str("listen_port = 9\n", &cfg, &line) == AUTHD_CFG_ERR_MISSING,
          "cfg: a missing required key is refused");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n", &cfg, &line) == AUTHD_CFG_ERR_MISSING,
          "cfg: a config with no listener at all is refused");
    CHECK(parse_str(BASE "nope = 1\n", &cfg, &line) == AUTHD_CFG_ERR_UNKNOWN_KEY,
          "cfg: an unknown key is refused");
    CHECK(parse_str(BASE "store_path = /t\n", &cfg, &line) == AUTHD_CFG_ERR_DUPLICATE_KEY,
          "cfg: a duplicate key is refused");
    CHECK(parse_str("store_path\n", &cfg, &line) == AUTHD_CFG_ERR_SYNTAX,
          "cfg: a line with no '=' is refused");
    CHECK(parse_str(" = /s\n", &cfg, &line) == AUTHD_CFG_ERR_SYNTAX,
          "cfg: an empty key is refused");

    /* bounds, each at and just past the edge */
    CHECK(parse_str(BASE, &cfg, &line) == AUTHD_CFG_OK && cfg.pin_floor_us == 10u,
          "cfg: pin_floor_us defaults to 10 (F288)");
    CHECK(parse_str(BASE "pin_floor_us = 10\n", &cfg, &line) == AUTHD_CFG_OK && cfg.pin_floor_us == 10u &&
          parse_str(BASE "pin_floor_us = 1000\n", &cfg, &line) == AUTHD_CFG_OK && cfg.pin_floor_us == 1000u,
          "cfg: pin_floor_us accepts 10 and 1000 (F288)");
    CHECK(parse_str(BASE "pin_floor_us = 9\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: pin_floor_us 9 is out of range (F288)");
    CHECK(parse_str(BASE "pin_floor_us = 1001\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: pin_floor_us 1001 is out of range (F288)");
    CHECK(parse_str(BASE "pin_floor_us = -1\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: pin_floor_us negative is refused (F288)");
    CHECK(parse_str(BASE, &cfg, &line) == AUTHD_CFG_OK && cfg.max_rotations_per_day == 16u,
          "cfg: max_rotations_per_day defaults to 16 (F644)");
    CHECK(parse_str(BASE "max_rotations_per_day = 0\n", &cfg, &line) == AUTHD_CFG_OK && cfg.max_rotations_per_day == 0u &&
          parse_str(BASE "max_rotations_per_day = 16\n", &cfg, &line) == AUTHD_CFG_OK && cfg.max_rotations_per_day == 16u &&
          parse_str(BASE "max_rotations_per_day = 1000\n", &cfg, &line) == AUTHD_CFG_OK && cfg.max_rotations_per_day == 1000u,
          "cfg: max_rotations_per_day accepts 0, 16 and 1000 (F644)");
    CHECK(parse_str(BASE "max_rotations_per_day = 1001\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: max_rotations_per_day 1001 is out of range (F644)");
    CHECK(parse_str(BASE "max_rotations_per_day = -1\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: max_rotations_per_day negative is refused (F644)");
    CHECK(parse_str(BASE "max_slots = 0\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: max_slots 0 is out of range");
    CHECK(parse_str(BASE "max_slots = 4097\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: max_slots 4097 is out of range");
    CHECK(parse_str(BASE "max_slots = 4096\n", &cfg, &line) == AUTHD_CFG_OK,
          "cfg: max_slots 4096 is accepted");
    CHECK(parse_str(BASE "handshake_timeout_ms = 99\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: a timeout under the floor is refused");
    CHECK(parse_str(BASE "idle_timeout_ms = 600001\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: a timeout over the ceiling is refused");
    CHECK(parse_str(BASE "pad_bucket = 32\n", &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: pad_bucket 32 is refused (a range check alone would admit it)");
    CHECK(parse_str(BASE "pad_bucket = 4096\n", &cfg, &line) == AUTHD_CFG_OK,
          "cfg: pad_bucket 4096 is accepted");
    CHECK(parse_str(BASE "listen_port = 65536\n", &cfg, &line) == AUTHD_CFG_ERR_DUPLICATE_KEY,
          "cfg: duplicate detection precedes range checking");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 99999999999\n",
                    &cfg, &line) == AUTHD_CFG_ERR_RANGE,
          "cfg: a number that would overflow is refused");

    /* the passphrase file is required: the daemon cannot open its key without
     * one, and V4-8b deliberately offers no env/argv alternative */
    CHECK(parse_str("store_path = /s\nkey_path = /k\nserver_id = s\nlisten_port = 9\n", &cfg, &line)
              == AUTHD_CFG_ERR_MISSING,
          "cfg: key_passphrase_file is required");
    CHECK(parse_str(BASE, &cfg, &line) == AUTHD_CFG_OK &&
          strcmp(cfg.key_passphrase_file, "/p") == 0,
          "cfg: key_passphrase_file is parsed into its own field");

    /* V4-13d: what the journal may say about a peer (spec §15). The default is
     * what every earlier release logged, so an upgrade changes nothing. */
    CHECK(parse_str(BASE, &cfg, &line) == AUTHD_CFG_OK &&
          cfg.log_identities == AUTHD_LOG_IDS_FULL && cfg.log_client_ip == AUTHD_LOG_IP_FULL,
          "cfg: log_identities and log_client_ip default to full");
    CHECK(parse_str(BASE "log_identities = hashed\nlog_client_ip = prefix\n", &cfg, &line) == AUTHD_CFG_OK &&
          cfg.log_identities == AUTHD_LOG_IDS_HASHED && cfg.log_client_ip == AUTHD_LOG_IP_PREFIX,
          "cfg: log_identities = hashed and log_client_ip = prefix parse");
    CHECK(parse_str(BASE "log_identities = off\nlog_client_ip = off\n", &cfg, &line) == AUTHD_CFG_OK &&
          cfg.log_identities == AUTHD_LOG_IDS_OFF && cfg.log_client_ip == AUTHD_LOG_IP_OFF,
          "cfg: both switches accept off");
    CHECK(parse_str(BASE "log_identities = full\nlog_client_ip = full\n", &cfg, &line) == AUTHD_CFG_OK &&
          cfg.log_identities == AUTHD_LOG_IDS_FULL && cfg.log_client_ip == AUTHD_LOG_IP_FULL,
          "cfg: both switches accept full");
    CHECK(parse_str(BASE "log_identities = yes\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
          parse_str(BASE "log_identities = Hashed\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
          parse_str(BASE "log_identities = prefix\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
          parse_str(BASE "log_identities = \n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: log_identities refuses anything but its three words (one of ip's included)");
    CHECK(parse_str(BASE "log_client_ip = /24\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
          parse_str(BASE "log_client_ip = hashed\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
          parse_str(BASE "log_client_ip = prefixes\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: log_client_ip refuses anything but its three words (one of ids' included)");
    CHECK(parse_str(BASE "log_client_ip = off\nlog_client_ip = full\n", &cfg, &line) == AUTHD_CFG_ERR_DUPLICATE_KEY,
          "cfg: a repeated log switch is a duplicate key");

    /* V4-14c, F92: an empty allowlist checks no peer credentials at all (Req
     * 11), so leaving it out is refused rather than silently accepted. */
    CHECK(parse_str(BASE "site_socket = /run/s.sock\n", &cfg, &line) == AUTHD_CFG_ERR_MISSING,
          "cfg: a site socket without site_uids is refused (Req 11)");
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33\n", &cfg, &line) == AUTHD_CFG_OK,
          "cfg: ...and accepted once site_uids names who may use it");
    /* V4-178, F252: a uid list is uids with commas BETWEEN them. A list that
     * ended in a comma was accepted while one that began with a comma, or
     * held two together, was refused: `site_uids = 33,` with the second uid
     * never typed started a daemon serving one fewer peer than was meant. */
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33,1001\n", &cfg, &line) == AUTHD_CFG_OK &&
              cfg.n_site_uids == 2u && cfg.site_uids[0] == (uid_t)33 && cfg.site_uids[1] == (uid_t)1001,
          "cfg: a list of two uids is two uids (the canary)");
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33,\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: a uid list ending in a comma is refused (F252)");
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33,1001,\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: ...after two uids as after one (F252)");
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = ,33\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
              parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33,,1001\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE &&
              parse_str(BASE "site_socket = /run/s.sock\nsite_uids = ,\n", &cfg, &line) == AUTHD_CFG_ERR_VALUE,
          "cfg: a leading comma, two together and a comma alone are refused as before");
    /* V4-160, F236: a refusal about the file as a whole says what it is about. */
    CHECK(parse_str(BASE "site_socket = /run/s.sock\n", &cfg, &line) == AUTHD_CFG_ERR_MISSING &&
          strcmp(authd_config_error_detail(), "site_uids (site_socket is set)") == 0,
          "cfg: a site socket without site_uids names site_uids (F236)");
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33\n", &cfg, &line) == AUTHD_CFG_OK &&
          authd_config_error_detail()[0] == '\0',
          "cfg: the detail of one parse is not left for the next (F236)");
    CHECK(parse_str("key_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 9\n", &cfg, &line)
              == AUTHD_CFG_ERR_MISSING && strcmp(authd_config_error_detail(), "store_path") == 0 &&
          parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nlisten_port = 9\n", &cfg, &line)
              == AUTHD_CFG_ERR_MISSING && strcmp(authd_config_error_detail(), "server_id") == 0,
          "cfg: a missing required key is named, the first and the last of the four (F236)");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n", &cfg, &line)
              == AUTHD_CFG_ERR_MISSING && strstr(authd_config_error_detail(), "listen_unix or listen_port") != NULL,
          "cfg: no listener at all is named as that (F236)");
    CHECK(parse_str(BASE "site_socket = /run/x.sock\nsite_uids = 33\nadmin_socket = /run/x.sock\n", &cfg, &line)
              == AUTHD_CFG_ERR_PATH_CLASH &&
          strcmp(authd_config_error_detail(), "site_socket and admin_socket") == 0,
          "cfg: one path for the site and admin sockets is refused, naming both (F236)");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
                    "listen_unix = /run/x.sock\nsite_socket = /run/x.sock\nsite_uids = 33\n", &cfg, &line)
              == AUTHD_CFG_ERR_PATH_CLASH &&
          strcmp(authd_config_error_detail(), "listen_unix and site_socket") == 0 &&
          parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
                    "listen_unix = /run/x.sock\nadmin_socket = /run/x.sock\n", &cfg, &line)
              == AUTHD_CFG_ERR_PATH_CLASH &&
          strcmp(authd_config_error_detail(), "listen_unix and admin_socket") == 0,
          "cfg: the proxy-facing socket on the path of either local socket is refused, naming both (F236)");
    CHECK(parse_str(BASE "site_socket = /run/s.sock\nsite_uids = 33\nadmin_socket = /run/a.sock\n", &cfg, &line)
              == AUTHD_CFG_OK,
          "cfg: three sockets on three paths are accepted (the canary)");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = sid\n"
                    "listen_unix = /run/p.sock\nproxy_protocol = v2\n", &cfg, &line) == AUTHD_CFG_ERR_MISSING,
          "cfg: proxy_protocol = v2 without proxy_uids is refused (Req 11)");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = sid\n"
                    "listen_unix = /run/p.sock\nproxy_protocol = v2\nproxy_uids = 33\n", &cfg, &line) == AUTHD_CFG_OK,
          "cfg: ...and accepted once proxy_uids names the proxy");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = sid\n"
                    "listen_unix = /run/p.sock\n", &cfg, &line) == AUTHD_CFG_OK,
          "cfg: a proxy-facing listener WITHOUT proxy_protocol still needs no proxy_uids (the development shape)");

    /* F420: a uid in both lists is found, wherever it sits in either list;
     * disjoint lists are not. Both the canary and the hit from parsed files,
     * the way --check-config will see them. */
    {
        uid_t u = 999u;
        CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = sid\n"
                        "listen_unix = /run/p.sock\nproxy_protocol = v2\nproxy_uids = 997\n"
                        "site_socket = /run/s.sock\nsite_uids = 33\n", &cfg, &line) == AUTHD_CFG_OK
                  && authd_config_shared_uid(&cfg, &u) == 0 && u == 999u,
              "cfg: site_uids 33 and proxy_uids 997 share no uid, and *uid_out is untouched (F420 canary)");
        CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = sid\n"
                        "listen_unix = /run/p.sock\nproxy_protocol = v2\nproxy_uids = 997,5,33\n"
                        "site_socket = /run/s.sock\nsite_uids = 7,33\n", &cfg, &line) == AUTHD_CFG_OK
                  && authd_config_shared_uid(&cfg, &u) == 1 && u == 33u,
              "cfg: 33, last in proxy_uids and second in site_uids, is found and named (F420)");
        CHECK(authd_config_shared_uid(&cfg, NULL) == 1, "cfg: a NULL uid_out is accepted (F420)");
    }

    /* the contract the fuzzer found broken: a failed parse applies nothing */
    {
        authd_config_t def;
        authd_config_defaults(&def);
        CHECK(parse_str(BASE "nope = 1\n", &cfg, &line) == AUTHD_CFG_ERR_UNKNOWN_KEY &&
              memcmp(&cfg, &def, sizeof cfg) == 0,
              "cfg: a failed parse leaves NOTHING applied, not even the good keys before it");
    }

    /* comments, blanks, no trailing newline, CRLF */
    CHECK(parse_str("# c\n\n" BASE, &cfg, &line) == AUTHD_CFG_OK, "cfg: comments and blank lines");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 9", &cfg, &line) == AUTHD_CFG_OK,
          "cfg: a final line without a newline still parses");
    CHECK(parse_str("store_path = /s\r\nkey_path = /k\r\nkey_passphrase_file = /p\r\nserver_id = s\r\nlisten_port = 9\r\n", &cfg, &line)
              == AUTHD_CFG_OK,
          "cfg: CRLF line endings are accepted");
    CHECK(parse_str(BASE "server_id = \n", &cfg, &line) == AUTHD_CFG_ERR_DUPLICATE_KEY,
          "cfg: an empty value on a duplicate key still reports the duplicate");
    CHECK(parse_str("store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = \nlisten_port = 9\n", &cfg, &line)
              == AUTHD_CFG_ERR_VALUE,
          "cfg: an empty required value is refused");
    /* a NUL inside a value must not be stored and handed to open() later */
    {
        const char raw[] = "store_path = /a\0b\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 9\n";
        CHECK(authd_config_parse((const uint8_t *)raw, sizeof raw - 1u, &cfg, &line) == AUTHD_CFG_ERR_VALUE,
              "cfg: a NUL byte inside a value is refused");
    }
}

/* ----------------------------------------------------------------- conn_io */

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static void test_conn_io(void)
{
    conn_io_t c;

    /* one whole frame in one push */
    conn_io_reset(&c);
    {
        uint8_t f[4 + 5];
        put_be32(f, 5);
        memcpy(f + 4, "hello", 5);
        CHECK(conn_io_push(&c, f, sizeof f) == CONN_IO_OK, "io: push a complete frame");
        const uint8_t *p = NULL; size_t n = 0;
        CHECK(conn_io_next_frame(&c, &p, &n) == 1 && n == 5 && memcmp(p, "hello", 5) == 0,
              "io: the frame comes back intact");
        conn_io_consume_frame(&c);
        CHECK(conn_io_next_frame(&c, &p, &n) == 0, "io: nothing left after consuming");
    }

    /* EVERY split point of a two-frame stream must reassemble identically */
    {
        uint8_t stream[(4 + 3) + (4 + 4)];
        put_be32(stream, 3); memcpy(stream + 4, "abc", 3);
        put_be32(stream + 7, 4); memcpy(stream + 11, "wxyz", 4);
        int all_ok = 1;
        for (size_t cut = 0; cut <= sizeof stream; cut++) {
            conn_io_reset(&c);
            if (conn_io_push(&c, stream, cut) != CONN_IO_OK) { all_ok = 0; break; }
            if (conn_io_push(&c, stream + cut, sizeof stream - cut) != CONN_IO_OK) { all_ok = 0; break; }
            const uint8_t *p = NULL; size_t n = 0;
            if (!conn_io_next_frame(&c, &p, &n) || n != 3 || memcmp(p, "abc", 3) != 0) { all_ok = 0; break; }
            conn_io_consume_frame(&c);
            if (!conn_io_next_frame(&c, &p, &n) || n != 4 || memcmp(p, "wxyz", 4) != 0) { all_ok = 0; break; }
            conn_io_consume_frame(&c);
            if (conn_io_next_frame(&c, &p, &n)) { all_ok = 0; break; }
        }
        CHECK(all_ok, "io: two frames reassemble identically at every one of the 16 split points");
    }

    /* byte-at-a-time delivery */
    {
        conn_io_reset(&c);
        uint8_t f[4 + 6];
        put_be32(f, 6); memcpy(f + 4, "abcdef", 6);
        int ok = 1;
        for (size_t i = 0; i < sizeof f; i++) {
            if (conn_io_push(&c, f + i, 1) != CONN_IO_OK) { ok = 0; break; }
            const uint8_t *p = NULL; size_t n = 0;
            const int have = conn_io_next_frame(&c, &p, &n);
            if (i + 1u < sizeof f && have) { ok = 0; break; }      /* not before the last byte */
            if (i + 1u == sizeof f && !have) { ok = 0; break; }    /* exactly at the last byte */
        }
        CHECK(ok, "io: a frame becomes available on exactly its final byte, not before");
    }

    /* illegal declared lengths are terminal and sticky */
    conn_io_reset(&c);
    { uint8_t h[4]; put_be32(h, 0);
      CHECK(conn_io_push(&c, h, 4) == CONN_IO_ERR_PROTOCOL, "io: a zero-length frame is refused"); }
    conn_io_reset(&c);
    { uint8_t h[4]; put_be32(h, (uint32_t)AUTHD_FRAME_MAX + 1u);
      CHECK(conn_io_push(&c, h, 4) == CONN_IO_ERR_PROTOCOL, "io: a frame one byte over the cap is refused");
      uint8_t good[4]; put_be32(good, 1);
      CHECK(conn_io_push(&c, good, 4) == CONN_IO_ERR_PROTOCOL,
            "io: the protocol error is sticky -- a good frame after a bad one is still refused"); }
    conn_io_reset(&c);
    { uint8_t h[4]; put_be32(h, (uint32_t)AUTHD_FRAME_MAX);
      CHECK(conn_io_push(&c, h, 4) == CONN_IO_OK, "io: a frame exactly at the cap is accepted"); }

    /* outbound: queue, partial send, completion, BUSY */
    conn_io_reset(&c);
    {
        const uint8_t body[4] = { 1, 2, 3, 4 };
        CHECK(conn_io_queue(&c, body, sizeof body) == CONN_IO_OK, "io: queue a reply");
        CHECK(conn_io_pending(&c) == 8u, "io: pending is header + payload");
        CHECK(conn_io_queue(&c, body, sizeof body) == CONN_IO_ERR_BUSY,
              "io: queueing over an unsent reply is BUSY");
        conn_io_sent(&c, 3);
        CHECK(conn_io_pending(&c) == 5u, "io: a partial send leaves the remainder pending");
        CHECK(conn_io_pending_ptr(&c) == c.out + 3, "io: the pending pointer advances");
        conn_io_sent(&c, 5);
        CHECK(conn_io_pending(&c) == 0u, "io: the reply completes");
        CHECK(conn_io_queue(&c, body, sizeof body) == CONN_IO_OK, "io: a new reply can be queued after flush");
        CHECK(conn_io_queue(&c, body, 0) == CONN_IO_ERR_ARG, "io: a zero-length reply is rejected");
    }

    /* V4-72 (F140): spec 8's cap -- a line, its LF included, is at most
     * AUTHD_LINE_MAX bytes -- whatever the reads that deliver it. The first
     * two pushes stay under the cap, so only the line's own length can refuse
     * it; before V4-72 any LF in the buffer passed the check. */
    {
        static uint8_t ln[AUTHD_LINE_MAX + 4u];
        const size_t a = 4096u, b = 4095u;
        for (int over = 0; over <= 1; over++) {
            const size_t total = AUTHD_LINE_MAX + (size_t)over;   /* LF included */
            memset(ln, ' ', total);
            ln[total - 1u] = '\n';
            conn_io_reset(&c);
            conn_io_set_mode(&c, CONN_IO_MODE_LINE);
            const int first = (conn_io_push(&c, ln, a) == CONN_IO_OK) &&
                              (conn_io_push(&c, ln + a, b) == CONN_IO_OK);
            const conn_io_status_t last = conn_io_push(&c, ln + a + b, total - a - b);
            if (!over) {
                const uint8_t *p = NULL; size_t n = 0;
                CHECK(first && last == CONN_IO_OK && conn_io_next_line(&c, &p, &n) == 1,
                      "io: a line of exactly 8192 bytes, LF included, in three reads, is served");
            } else {
                CHECK(first && last == CONN_IO_ERR_PROTOCOL,
                      "io: a line of 8193 bytes, LF included, in three reads under the cap, is refused");
            }
        }
        /* The same rule for a second line behind a complete first one. */
        conn_io_reset(&c);
        conn_io_set_mode(&c, CONN_IO_MODE_LINE);
        memset(ln, ' ', AUTHD_LINE_MAX + 3u);
        ln[0] = 'P'; ln[1] = '\n';                       /* a 2-byte first line */
        ln[2u + AUTHD_LINE_MAX] = '\n';                  /* a second of 8193 */
        const int ok1 = conn_io_push(&c, ln, 4096u) == CONN_IO_OK;
        CHECK(ok1 && conn_io_push(&c, ln + 4096u, AUTHD_LINE_MAX + 3u - 4096u) == CONN_IO_ERR_PROTOCOL,
              "io: an over-cap line behind a complete one is refused too");
        conn_io_reset(&c);
    }
}

/* ------------------------------------------------------------------ evloop */

typedef struct {
    int frames;
    int close_calls;
    size_t last_len;
    int echo;
    int close_after;
    const char *canary;       /* if set, on_frame records whether it is in the slot */
    int canary_seen_live;
    const char *ahead;        /* V4-54: bytes expected BEHIND the frame being served ... */
    int ahead_at;             /* ... when h->frames reaches this */
    int ahead_seen;
    int establish;            /* V4-69: mark the slot's handshake complete, as authd_conn does */
    evloop_t *note_ev;        /* V4-330 (F619): the handler "took until" note_ms */
    uint64_t note_ms;
} harness_t;

static ev_action_t on_frame(void *user, authd_slot_t *slot, const uint8_t *payload, size_t len)
{
    harness_t *h = (harness_t *)user;
    h->frames++;
    h->last_len = len;
    if (h->canary != NULL &&
        memmem(slot->io.in, sizeof slot->io.in, h->canary, strlen(h->canary)) != NULL) {
        /* observed while the frame is genuinely in the slot's buffer -- this is
         * what stops the post-close absence check below from being vacuous */
        h->canary_seen_live = 1;
    }
    if (h->ahead != NULL && h->frames == h->ahead_at &&
        memmem(payload + len, (size_t)(slot->io.in + slot->io.in_len - (payload + len)),
               h->ahead, strlen(h->ahead)) != NULL) {
        h->ahead_seen = 1;
    }
    if (h->establish) {
        slot->established = 1;
    }
    if (h->note_ev != NULL) {
        evloop_note_time(h->note_ev, h->note_ms);
    }
    if (h->echo) {
        (void)conn_io_queue(&slot->io, payload, len);
    }
    return h->close_after ? EV_ACTION_CLOSE : EV_ACTION_CONTINUE;
}

static void on_close(void *user, authd_slot_t *slot)
{
    (void)slot;
    ((harness_t *)user)->close_calls++;
}

static int dial(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (const struct sockaddr *)&a, sizeof a) != 0) { (void)close(fd); return -1; }
    return fd;
}

/* Runs the loop until `pred` holds, holding time fixed so only I/O
 * progresses. V4-37: these were fixed counts of three to six turns, and the
 * comment here promised a predicate the function never took. A loaded
 * machine (a busy CI runner, the sanitizers, a parallel ctest) can need more
 * turns than a count allows, and the test then fails for a reason that is
 * not a defect. The ceiling -- 2,000 turns, at most 10 ms each -- bounds a
 * predicate that never holds, and that is a FAILED CHECK of its own, named by
 * the predicate: a wait that never ends as intended must not pass just
 * because the check after it happens to hold anyway. */
#define PUMP_UNTIL(ev, now, pred) ({ int _ok = 0;                                  \
    for (int _i = 0; _i < 2000; _i++) {                                         \
        if (pred) { _ok = 1; break; }                                            \
        (void)evloop_run_once((ev), 10, (now));                                  \
    }                                                                            \
    check(_ok, "ev: the loop reached, within 2,000 turns: " #pred);              \
    _ok; })

/* A fixed number of turns, for the one place nothing is awaited. */
static void pump_n(evloop_t *ev, uint64_t now, int iters)
{
    for (int i = 0; i < iters; i++) {
        (void)evloop_run_once(ev, 10, now);
    }
}

static int partial_buffered(const authd_slot_t *slots, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (memmem(slots[i].io.in, sizeof slots[i].io.in, "PART", 4) != NULL) { return 1; }
    }
    return 0;
}

static void test_evloop(void)
{
    enum { NSLOTS = 2 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;

    memset(&h, 0, sizeof h);
    h.echo = 1;

    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK && port != 0,
          "ev: loopback listener binds an ephemeral port");
    CHECK(evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, on_close, &h) == 0, "ev: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "ev: listener registered");

    /* accept + echo one frame */
    int c1 = dial(port);
    CHECK(c1 >= 0, "ev: client connects");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
    CHECK(evloop_active(&ev) == 1u, "ev: the connection occupies exactly one slot");
    CHECK(slots[0].deadline_ms == 1000u + 5000u,
          "ev: a fresh connection gets the HANDSHAKE deadline");

    {
        uint8_t f[4 + 5];
        put_be32(f, 5); memcpy(f + 4, "hello", 5);
        CHECK(write(c1, f, sizeof f) == (ssize_t)sizeof f, "ev: client sends a frame");
        /* Until the reply is written too: the read below blocks, and an
         * unflushed reply would hang it rather than fail. */
        (void)PUMP_UNTIL(&ev, 1000, h.frames >= 1 && conn_io_pending(&slots[0].io) == 0u);
        CHECK(h.frames == 1 && h.last_len == 5, "ev: the loop delivered exactly one 5-byte frame");
        uint8_t back[4 + 5];
        ssize_t got = read(c1, back, sizeof back);
        CHECK(got == (ssize_t)sizeof back && memcmp(back + 4, "hello", 5) == 0,
              "ev: the echoed reply arrives complete");
        /* V4-69: a frame served before the handshake completes leaves the
         * handshake deadline where accept put it. */
        CHECK(slots[0].deadline_ms == 1000u + 5000u,
              "ev: a frame served before the handshake completes does NOT re-arm the deadline");
    }

    /* the frame that completes the handshake switches to the idle timeout */
    {
        h.establish = 1;
        uint8_t f[4 + 5];
        put_be32(f, 5); memcpy(f + 4, "estab", 5);
        CHECK(write(c1, f, sizeof f) == (ssize_t)sizeof f, "ev: client sends a second frame");
        (void)PUMP_UNTIL(&ev, 1000, h.frames >= 2 && conn_io_pending(&slots[0].io) == 0u);
        uint8_t back[4 + 5];
        CHECK(read(c1, back, sizeof back) == (ssize_t)sizeof back, "ev: its echo arrives");
        h.establish = 0;
    }

    /* V4-330 (F619): a handler that outlasts the iteration says so, and the
     * idle deadline is counted from when the frame was served. */
    {
        /* V4-332 (F623): a second connection, still in its handshake, whose
         * deadline is the one accept gave it. */
        const int c2 = dial(port);
        CHECK(c2 >= 0, "ev: a second client connects");
        (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 2u);
        CHECK(slots[1].state != SLOT_FREE && slots[1].deadline_ms == 1000u + 5000u,
              "ev: it has the handshake deadline (the canary)");
        h.note_ev = &ev; h.note_ms = 1000u + 300000u;
        uint8_t f[4 + 5];
        put_be32(f, 5); memcpy(f + 4, "block", 5);
        CHECK(write(c1, f, sizeof f) == (ssize_t)sizeof f, "ev: client sends a frame whose handler blocks");
        (void)PUMP_UNTIL(&ev, 1000, h.frames >= 3 && conn_io_pending(&slots[0].io) == 0u);
        uint8_t back[4 + 5];
        CHECK(read(c1, back, sizeof back) == (ssize_t)sizeof back, "ev: its echo arrives");
        CHECK(slots[0].deadline_ms == 1000u + 300000u + 20000u,
              "ev: a frame whose handler outlasted the iteration re-arms the deadline from when it was served (F619)");
        CHECK(slots[1].state != SLOT_FREE && slots[1].deadline_ms == 1000u + 5000u + 300000u,
              "ev: a handshake in flight is not charged for the time a handler blocked either (F623)");
        h.note_ev = NULL;
        (void)close(c2);
        (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
        CHECK(ev.closed_deadline == 0u && h.close_calls == 1,
              "ev: and it is open until its peer leaves (F623)");
        /* An earlier time than one already noted changes nothing. */
        evloop_note_time(&ev, 9u);
        evloop_note_time(&ev, 5u);
        CHECK(ev.late_ms == 9u, "ev: a time earlier than one already noted is ignored (F619)");
        (void)evloop_run_once(&ev, 0, 1000u + 300000u);
        CHECK(evloop_active(&ev) == 1u, "ev: and the connection is open at the time the handler ended (F619)");
        CHECK(ev.late_ms == 0u, "ev: what a handler noted lasts for its own iteration only (F619)");
    }

    /* the deadline, with its lower bound */
    {
        CHECK(slots[0].established == 1, "ev: the slot is marked established");
        /* the frame above re-armed it to the idle timeout */
        CHECK(slots[0].deadline_ms == 1000u + 300000u + 20000u,
              "ev: once established, serving a frame re-arms the deadline to the IDLE timeout");
        const uint64_t dl = slots[0].deadline_ms;
        (void)evloop_run_once(&ev, 0, dl - 1u);
        CHECK(evloop_active(&ev) == 1u, "ev: the connection is STILL OPEN one ms before its deadline");
        (void)evloop_run_once(&ev, 0, dl);
        CHECK(evloop_active(&ev) == 0u, "ev: the connection is closed at its deadline");
        CHECK(ev.closed_deadline == 1u, "ev: the deadline close is counted");
        CHECK(h.close_calls == 2, "ev: on_close ran for the expired slot");
        CHECK(slots[0].established == 0, "ev: a released slot is no longer established (V4-69)");
    }
    (void)close(c1);

    /* slot exhaustion: NSLOTS accepted, the next refused */
    {
        int a = dial(port), b = dial(port), c = dial(port);
        CHECK(a >= 0 && b >= 0 && c >= 0, "ev: three clients connect");
        (void)PUMP_UNTIL(&ev, 2000, evloop_active(&ev) == (size_t)NSLOTS && ev.refused_no_slot >= 1u);
        CHECK(evloop_active(&ev) == (size_t)NSLOTS, "ev: only max_slots connections are held");
        CHECK(ev.refused_no_slot >= 1u, "ev: the connection beyond capacity is refused, not queued");
        (void)close(a); (void)close(b); (void)close(c);
        (void)PUMP_UNTIL(&ev, 2000, evloop_active(&ev) == 0u);
    }

    /* a slot is wiped before reuse -- with a present canary so it is not vacuous */
    {
        evloop_close_all(&ev);
        pump_n(&ev, 3000, 2);   /* nothing to await: close_all is synchronous */
        int d = dial(port);
        CHECK(d >= 0, "ev: reuse client connects");
        (void)PUMP_UNTIL(&ev, 3000, evloop_active(&ev) == 1u);
        uint8_t f[4 + 6];
        put_be32(f, 6); memcpy(f + 4, "SECRET", 6);
        h.canary = "SECRET";
        h.canary_seen_live = 0;
        CHECK(write(d, f, sizeof f) == (ssize_t)sizeof f, "ev: reuse client sends a marker frame");
        (void)PUMP_UNTIL(&ev, 3000, h.canary_seen_live == 1);
        CHECK(h.canary_seen_live == 1,
              "ev: the canary IS observable in the live slot (the wipe check is not vacuous)");
        (void)close(d);
        evloop_close_all(&ev);
        int still = 0;
        for (int i = 0; i < NSLOTS; i++) {
            if (memmem(slots[i].io.in, sizeof slots[i].io.in, "SECRET", 6) != NULL ||
                memmem(slots[i].io.out, sizeof slots[i].io.out, "SECRET", 6) != NULL) {
                still = 1;
            }
        }
        CHECK(!still, "ev: closing a slot wipes its buffers, so the next connection cannot see them");
    }

    /* The case the wipe-on-close actually exists for: a PARTIAL frame that
     * never completes. A consumed frame is already zeroed by
     * conn_io_consume_frame, so it cannot distinguish the close-wipe; bytes
     * that were never consumed can, and only evloop_close_slot clears them. */
    {
        int d = dial(port);
        CHECK(d >= 0, "ev: partial-frame client connects");
        (void)PUMP_UNTIL(&ev, 5000, evloop_active(&ev) == 1u);
        uint8_t part[4 + 4];
        put_be32(part, 32);                    /* declares 32 bytes ... */
        memcpy(part + 4, "PART", 4);           /* ... but sends only 4 */
        CHECK(write(d, part, sizeof part) == (ssize_t)sizeof part,
              "ev: client sends an incomplete frame");
        (void)PUMP_UNTIL(&ev, 5000, partial_buffered(slots, NSLOTS));
        int live = 0;
        for (int i = 0; i < NSLOTS; i++) {
            if (memmem(slots[i].io.in, sizeof slots[i].io.in, "PART", 4) != NULL) { live = 1; }
        }
        CHECK(live, "ev: the unconsumed partial frame IS buffered (this check is not vacuous)");
        (void)close(d);
        evloop_close_all(&ev);
        int left = 0;
        for (int i = 0; i < NSLOTS; i++) {
            if (memmem(slots[i].io.in, sizeof slots[i].io.in, "PART", 4) != NULL) { left = 1; }
        }
        CHECK(!left, "ev: an UNCONSUMED partial frame is wiped when the slot is released");
    }

    /* graceful drain: stop accepting, existing connections finish */
    {
        int e = dial(port);
        CHECK(e >= 0, "ev: drain client connects");
        (void)PUMP_UNTIL(&ev, 4000, evloop_active(&ev) == 1u);
        CHECK(evloop_active(&ev) == 1u, "ev: drain client is accepted before the stop");
        evloop_stop(&ev);
        CHECK(evloop_drained(&ev) == 0,
              "ev: a stopped loop whose protocol connection is still open is not drained");
        int late = dial(port);
        (void)PUMP_UNTIL(&ev, 4000, evloop_active(&ev) == 0u);
        CHECK(ev.accepted >= 1u, "ev: accepted counter is live");
        CHECK(evloop_active(&ev) == 0u, "ev: after the drain every slot is released");
        CHECK(evloop_drained(&ev) == 1, "ev: ...and the loop then reports the drain finished");
        if (late >= 0) { (void)close(late); }
        (void)close(e);
    }

    evloop_close_all(&ev);
    listener_close(&lfd, NULL);
}

/* ----------------------------------- V4-54: peers that pipeline or never read
 *
 * The loop is half-duplex: once a served frame's reply is queued, it neither
 * polls for nor consumes input until that reply has gone out, and conn_io holds
 * one reply at a time. Nothing drove either half of that before V4-54: no
 * test had ever filled a socket the daemon writes to.
 * What it must give a peer:
 *  - frames sent back to back are all served, in order, without the peer having
 *    to send anything more -- a peer that pipelines and then waits must not wait
 *    for its deadline;
 *  - a peer that sends and never reads stops being served, holds at most one
 *    unsent reply, and is still closed at its deadline;
 *  - when it does read, every reply arrives byte for byte, however the writes
 *    were split. */

/* A Unix stream socket, not loopback TCP: TCP's buffers autotune (macOS gave a
 * 4096-byte SO_RCVBUF 326,640 bytes and absorbed every reply), and a Unix
 * socket's hold what they are set to, so "the peer's buffers are full" is a
 * state the test can reach on purpose. */
static int dial_unix_small(const char *path, int bufsz)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    (void)snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    if (connect(fd, (const struct sockaddr *)&a, sizeof a) != 0) { (void)close(fd); return -1; }
    if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) != 0) { (void)close(fd); return -1; }
    return fd;
}

static authd_slot_t *live_slot(authd_slot_t *slots, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (slots[i].state != SLOT_FREE) { return &slots[i]; }
    }
    return NULL;
}

/* Reads until `want` bytes have arrived, pumping the loop between reads;
 * returns how many did. */
static size_t pump_read(evloop_t *ev, uint64_t now, int fd, uint8_t *buf, size_t want)
{
    size_t got = 0;
    for (int turn = 0; turn < 4000 && got < want; turn++) {
        (void)evloop_run_once(ev, 1, now);
        struct pollfd pf = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pf, 1, 1) == 1) {
            const ssize_t r = read(fd, buf + got, want - got);
            if (r <= 0) { break; }
            got += (size_t)r;
        }
    }
    return got;
}

static void test_pipelined(void)
{
    static authd_slot_t slots[1];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;
    memset(&h, 0, sizeof h);
    h.echo = 1;
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK && port != 0, "pipe: listener binds");
    CHECK(evloop_init(&ev, slots, 1, 5000u, 20000u, on_frame, on_close, &h) == 0, "pipe: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "pipe: listener registered");

    /* Two small frames in one write, then two maximum-size ones: a maximum
     * frame fills the input buffer exactly, so the bytes pipelined behind it
     * must wait for room rather than overflow it. */
    static uint8_t big[2 * (4 + AUTHD_FRAME_MAX)], back[sizeof big];
    struct { const char *what; size_t len; } runs[] = {
        { "two small frames", 5u },
        { "two maximum-size frames", AUTHD_FRAME_MAX },
    };
    for (size_t r = 0; r < sizeof runs / sizeof runs[0]; r++) {
        const size_t one = 4u + runs[r].len, both = 2u * one;
        for (int i = 0; i < 2; i++) {
            put_be32(big + (size_t)i * one, (uint32_t)runs[r].len);
            memset(big + (size_t)i * one + 4, i ? 'B' : 'A', runs[r].len);
        }
        int c = dial(port);
        CHECK(c >= 0, "pipe: client connects");
        (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
        const int before = h.frames;
        /* The small pair fits one read; the probe says it arrived as one, so
         * the check below is about a frame that was already here. */
        h.ahead = (r == 0) ? "BBBBB" : NULL;
        h.ahead_at = before + 1;
        h.ahead_seen = 0;
        size_t off = 0;
        while (off < both) {
            const ssize_t w = write(c, big + off, both - off);
            if (w <= 0) { break; }
            off += (size_t)w;
        }
        char what[160];
        (void)snprintf(what, sizeof what, "pipe: %s written back to back", runs[r].what);
        CHECK(off == both, what);
        const size_t got = pump_read(&ev, 1000, c, back, both);
        (void)snprintf(what, sizeof what,
                       "pipe: %s are both served without the peer sending more (served %d, %zu of %zu bytes back)",
                       runs[r].what, h.frames - before, got, both);
        CHECK(h.frames - before == 2 && got == both, what);
        (void)snprintf(what, sizeof what, "pipe: %s: both replies arrive in order, byte for byte", runs[r].what);
        CHECK(got == both && memcmp(back, big, both) == 0, what);
        if (r == 0) {
            CHECK(h.ahead_seen, "pipe: the second frame was already buffered when the first was served (not vacuous)");
        }
        (void)close(c);
        (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 0u);
    }
    evloop_close_all(&ev);
    listener_close(&lfd, NULL);
}

/* Each reply larger than the whole socket buffer, so it cannot go out in one
 * write: Linux doubles a 4096-byte SO_SNDBUF to 8192, and there a 6004-byte
 * reply went out whole every time (0 of 64 writes partial, measured on WSL 2's
 * 6.18 kernel), which would leave the part-sent check below with nothing to see. */
enum { BP_FRAMES = 64, BP_LEN = 10000, BP_FRAME = 4 + BP_LEN };

/* Writes what the socket takes and pumps, until neither the client's sending
 * nor the daemon's serving has moved for 300 turns. */
static void bp_stall(evloop_t *ev, uint64_t now, int c, const uint8_t *sent, size_t total, size_t *off,
                     const harness_t *h, const authd_slot_t *s, int *partial, size_t *max_pending)
{
    int still = 0;
    for (int turn = 0; turn < 20000 && still < 300; turn++) {
        const size_t off0 = *off;
        const int f0 = h->frames;
        if (*off < total) {
            const ssize_t w = write(c, sent + *off, total - *off);
            if (w > 0) { *off += (size_t)w; }
        }
        (void)evloop_run_once(ev, 1, now);
        const size_t p = conn_io_pending(&s->io);
        if (p > *max_pending) { *max_pending = p; }
        if (p > 0u && p < (size_t)BP_FRAME) { *partial = 1; }
        still = (*off == off0 && h->frames == f0) ? still + 1 : 0;
    }
}

/* V4-333 (F630): a deadline that had passed when the iteration began is
 * acted on, whatever a handler in that iteration then says of the time.
 * V4-332 moved every deadline on before it looked, so a handler that blocked
 * for longer than a connection was overdue carried it back into the future.
 * Two established connections: A falls silent; B's request is the one whose
 * handler blocks. The iteration is run only once B's bytes can be read, so
 * that the note is made in the very iteration that finds A late. */
static void test_overdue_before_a_block(void)
{
    enum { NS = 4 };
    static authd_slot_t slots[NS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;
    memset(&h, 0, sizeof h);
    h.echo = 1;
    h.establish = 1;
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK, "overdue: the listener binds");
    CHECK(evloop_init(&ev, slots, NS, 5000u, 20000u, on_frame, on_close, &h) == 0 &&
          evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "overdue: the loop starts");
    uint8_t f[4 + 5], back[4 + 5];
    put_be32(f, 5); memcpy(f + 4, "hello", 5);

    const int a = dial(port);
    CHECK(a >= 0 && write(a, f, sizeof f) == (ssize_t)sizeof f, "overdue: A connects and sends a frame");
    (void)PUMP_UNTIL(&ev, 1000, h.frames >= 1 && conn_io_pending(&slots[0].io) == 0u);
    CHECK(read(a, back, sizeof back) == (ssize_t)sizeof back && slots[0].deadline_ms == 1000u + 20000u,
          "overdue: A is established, on the idle deadline");
    const int b = dial(port);
    CHECK(b >= 0 && write(b, f, sizeof f) == (ssize_t)sizeof f, "overdue: B connects and sends a frame");
    (void)PUMP_UNTIL(&ev, 10000, h.frames >= 2 && conn_io_pending(&slots[1].io) == 0u);
    CHECK(read(b, back, sizeof back) == (ssize_t)sizeof back && slots[1].deadline_ms == 10000u + 20000u,
          "overdue: B is established later, with a later deadline");

    /* At 26000 A is five seconds overdue and B is not. B's handler will say
     * it ran until 32000: six seconds, more than A is overdue by. */
    CHECK(write(b, f, sizeof f) == (ssize_t)sizeof f, "overdue: B sends the request whose handler blocks");
    struct pollfd pb = { .fd = slots[1].fd, .events = POLLIN, .revents = 0 };
    CHECK(poll(&pb, 1, 5000) == 1, "overdue: B's request can be read before the iteration begins");
    h.note_ev = &ev; h.note_ms = 26000u + 6000u;
    (void)evloop_run_once(&ev, 0, 26000u);
    h.note_ev = NULL;
    CHECK(h.frames == 3, "overdue: the handler ran, and noted the time, in that iteration (the canary)");
    CHECK(slots[0].state == SLOT_FREE && ev.closed_deadline == 1u,
          "overdue: a connection already past its deadline is closed, though a handler then blocked for longer than it was overdue (F630)");
    CHECK(slots[1].state != SLOT_FREE && slots[1].deadline_ms == 26000u + 20000u + 6000u,
          "overdue: and the one that was not overdue is moved on by the block (F623, the canary)");
    (void)close(a); (void)close(b);
    evloop_close_all(&ev);
    (void)close(lfd);
}

static void test_backpressure(void)
{
    enum { NSLOTS = 2 };
    static authd_slot_t slots[NSLOTS];
    static uint8_t sent[BP_FRAMES * BP_FRAME], recvd[BP_FRAMES * BP_FRAME];
    const size_t total = sizeof sent;
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    memset(&h, 0, sizeof h);
    h.echo = 1;
    h.establish = 1;   /* V4-69: these slots stand for live sessions, on the idle deadline */
    /* mkdtemp, not a pid-keyed name (audit F114). */
    char dir[] = "/tmp/authd-evl-XXXXXX", path[64];
    CHECK(mkdtemp(dir) != NULL, "bp: a scratch directory for the socket");
    (void)snprintf(path, sizeof path, "%s/bp.sock", dir);
    CHECK(listener_open_unix(path, 8, LISTENER_MODE_PRIVATE, &lfd) == LISTENER_OK, "bp: a Unix listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, on_close, &h) == 0, "bp: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "bp: listener registered");
    for (int i = 0; i < BP_FRAMES; i++) {
        uint8_t *f = sent + (size_t)i * BP_FRAME;
        put_be32(f, BP_LEN);
        memset(f + 4, 0x21 + (i % 90), BP_LEN);       /* each frame its own bytes */
        f[4] = (uint8_t)i;
    }

    /* 1. Everything the socket will take, and nothing read. */
    const int small = 4096;
    int c = dial_unix_small(path, small);
    CHECK(c >= 0, "bp: a non-blocking client connects with a small receive buffer");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
    authd_slot_t *s = live_slot(slots, NSLOTS);
    CHECK(s != NULL && setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0,
          "bp: the daemon's side gets a small send buffer");
    if (s == NULL) { (void)close(c); listener_close(&lfd, path); (void)rmdir(dir); return; }
    size_t off = 0, max_pending = 0;
    int partial = 0;
    bp_stall(&ev, 1000, c, sent, total, &off, &h, s, &partial, &max_pending);
    const int served = h.frames;
    char what[200];
    (void)snprintf(what, sizeof what,
                   "bp: a peer that reads nothing stops being served (%d of %d frames served, %zu of %zu bytes sent)",
                   served, BP_FRAMES, off, total);
    CHECK(served < BP_FRAMES && conn_io_pending(&s->io) > 0u, what);
    pump_n(&ev, 1000, 200);
    CHECK(h.frames == served, "bp: ...and stays unserved: no frame is consumed while its reply waits");
    CHECK(max_pending <= (size_t)BP_FRAME, "bp: the daemon never holds more than one unsent reply");
    CHECK(evloop_active(&ev) == 1u, "bp: the stalled peer is still connected before its deadline");

    /* 2. The peer reads: everything is served and comes back exact. */
    size_t got = 0;
    for (int turn = 0; turn < 40000 && got < total; turn++) {
        const ssize_t r = read(c, recvd + got, total - got);
        if (r > 0) { got += (size_t)r; }
        if (off < total) {
            const ssize_t w = write(c, sent + off, total - off);
            if (w > 0) { off += (size_t)w; }
        }
        (void)evloop_run_once(&ev, 1, 1000);
        const size_t p = conn_io_pending(&s->io);
        if (p > 0u && p < (size_t)BP_FRAME) { partial = 1; }
    }
    (void)snprintf(what, sizeof what,
                   "bp: once the peer reads, all %d frames are served and every reply arrives (%d served, %zu of %zu bytes)",
                   BP_FRAMES, h.frames, got, total);
    CHECK(h.frames == BP_FRAMES && got == total, what);
    CHECK(got == total && memcmp(recvd, sent, total) == 0,
          "bp: ...in order, byte for byte, however the writes were split");
    CHECK(partial, "bp: a reply was seen part-sent (the resumed-write path ran, so the check above is not vacuous)");
    (void)close(c);
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 0u);

    /* 3. A peer that never reads is still closed at its deadline. */
    int d = dial_unix_small(path, small);
    CHECK(d >= 0, "bp: a second stalling client connects");
    (void)PUMP_UNTIL(&ev, 50000, evloop_active(&ev) == 1u);
    s = live_slot(slots, NSLOTS);
    CHECK(s != NULL && setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0,
          "bp: its side gets a small send buffer too");
    if (s != NULL) {
        off = 0;
        bp_stall(&ev, 50000, d, sent, total, &off, &h, s, &partial, &max_pending);
        CHECK(conn_io_pending(&s->io) > 0u, "bp: the second peer is stalled with a reply unsent");
        const uint64_t dl = s->deadline_ms;
        CHECK(dl == 50000u + 20000u, "bp: its deadline is the idle timeout from its last served frame");
        const uint64_t closed0 = ev.closed_deadline;
        (void)evloop_run_once(&ev, 0, dl - 1u);
        CHECK(evloop_active(&ev) == 1u, "bp: a stalled peer is still open one ms before its deadline");
        (void)evloop_run_once(&ev, 0, dl);
        CHECK(evloop_active(&ev) == 0u && ev.closed_deadline == closed0 + 1u,
              "bp: a peer that never reads is closed at its deadline, its reply unsent");
    }
    (void)close(d);

    /* 4. A peer that vanishes with a reply still unsent (V4-56). Nothing can
     * reach it any more, so the slot must go at once -- not be polled until
     * its deadline. macOS reports such a socket as POLLHUP alone, with no
     * POLLOUT and no POLLERR, so a loop that writes only on POLLOUT and closes
     * on POLLHUP only when nothing is pending kept it, and poll() returned at
     * once on every turn: a spin until the deadline. */
    int e = dial_unix_small(path, small);
    CHECK(e >= 0, "bp: a third stalling client connects");
    (void)PUMP_UNTIL(&ev, 90000, evloop_active(&ev) == 1u);
    s = live_slot(slots, NSLOTS);
    CHECK(s != NULL && setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0,
          "bp: its side gets a small send buffer too");
    if (s != NULL) {
        off = 0;
        bp_stall(&ev, 90000, e, sent, total, &off, &h, s, &partial, &max_pending);
        CHECK(conn_io_pending(&s->io) > 0u, "bp: the third peer is stalled with a reply unsent");
        const uint64_t closed0 = ev.closed_deadline;
        (void)close(e);
        e = -1;
        int turns = 0;
        struct timeval t0, t1;
        (void)gettimeofday(&t0, NULL);
        while (turns < 200 && evloop_active(&ev) != 0u) {
            (void)evloop_run_once(&ev, 10, 90000);
            turns++;
        }
        (void)gettimeofday(&t1, NULL);
        const long ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L + (long)(t1.tv_usec - t0.tv_usec) / 1000L;
        char what[200];
        (void)snprintf(what, sizeof what,
                       "bp: a peer that vanishes with a reply unsent frees its slot at once (%d turns in %ld ms), not at its deadline",
                       turns, ms);
        CHECK(evloop_active(&ev) == 0u && turns <= 3 && ev.closed_deadline == closed0, what);
    }
    if (e >= 0) { (void)close(e); }

    /* 5. ...but a peer that only half-closes -- sends its frame, then shuts
     * down its sending side -- still gets its reply. Closing every slot on
     * POLLHUP would also have ended 4's spin, and would have broken this. */
    int f = dial_unix_small(path, small);
    CHECK(f >= 0, "bp: a half-closing client connects");
    (void)PUMP_UNTIL(&ev, 90000, evloop_active(&ev) == 1u);
    {
        const size_t one = (size_t)BP_FRAME;
        size_t woff = 0;
        for (int turn = 0; turn < 2000 && woff < one; turn++) {
            const ssize_t w = write(f, sent + woff, one - woff);
            if (w > 0) { woff += (size_t)w; }
            (void)evloop_run_once(&ev, 1, 90000);
        }
        CHECK(woff == one && shutdown(f, SHUT_WR) == 0, "bp: it sends one frame and shuts down its sending side");
        const size_t got5 = pump_read(&ev, 90000, f, recvd, one);
        CHECK(got5 == one && memcmp(recvd, sent, one) == 0,
              "bp: a peer that half-closes after its frame still gets the whole reply");
    }
    if (f >= 0) { (void)close(f); }
    evloop_close_all(&ev);
    listener_close(&lfd, path);
    (void)rmdir(dir);
}

/* ------------------------------------------------------------- log hygiene */

static void test_log_hygiene(void)
{
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (f == NULL) {
        printf("SKIP: open_memstream unavailable; log hygiene not checked\n");
        return;
    }
    authd_log_init(f, AUTHD_LOG_INFO);

    /* PRESENT CANARY: an identifier IS logged, so the absence checks below are
     * checking a stream that actually contains something. */
    const uint8_t id[] = { 'o','p','e','r','a','t','o','r','-','1' };
    authd_log_slot_id(AUTHD_LOG_INFO, "peer-identified", 3, id, sizeof id);
    fflush(f);
    CHECK(len > 0 && strstr(buf, "operator-1") != NULL,
          "log: an identity IS logged (the never-list check is not vacuous)");

    /* a hostile identifier cannot inject a newline or smuggle binary */
    const uint8_t evil[] = { 'a', '\n', 'e','v','e','n','t','=','f','a','k','e', 0x00, 'b' };
    authd_log_slot_id(AUTHD_LOG_WARN, "peer-identified", 4, evil, sizeof evil);
    fflush(f);
    CHECK(strstr(buf, "\nevent=fake") == NULL,
          "log: a newline inside an identifier is escaped, not passed through");

    /* over-long identifiers are truncated and marked */
    uint8_t longid[200];
    memset(longid, 'x', sizeof longid);
    authd_log_slot_id(AUTHD_LOG_INFO, "peer-identified", 5, longid, sizeof longid);
    fflush(f);
    CHECK(strstr(buf, "~") != NULL, "log: an over-long identifier is truncated and marked");

    /* level filtering */
    authd_log_init(f, AUTHD_LOG_ERROR);
    const size_t before = len;
    authd_log_event(AUTHD_LOG_INFO, "should-not-appear");
    fflush(f);
    CHECK(len == before, "log: an INFO event is suppressed at ERROR level");
    authd_log_event(AUTHD_LOG_ERROR, "should-appear");
    fflush(f);
    CHECK(len > before, "log: an ERROR event is still emitted");

    fclose(f);
    free(buf);
    authd_log_init(stderr, AUTHD_LOG_ERROR);
}

/* ---------------------------------------------------------------- memlock */

/*
 * V4-11 / finding F6. The hazard S1 measured is that a too-small
 * RLIMIT_MEMLOCK is SILENT: every sodium_malloc still succeeds and the
 * secrets simply stop being locked. So the check has to be driven under a
 * limit that is genuinely lowered, not merely asserted about the ambient one
 * -- which is also what stops this test passing for the wrong reason on a
 * host that happens to run unlimited.
 *
 * Lowering the soft limit is permitted to an unprivileged process; raising it
 * back is permitted only up to the hard limit, which is why the original is
 * captured and restored rather than guessed.
 */
/* ------------------------------------------------------- F62: poll fairness */

/*
 * Audit finding F62. The two slot pools exist so that a burst of handshakes
 * cannot lock the site out of the local API -- but both were polled through
 * ONE array bounded by a single 4096 constant, filled protocol-pool-first. At
 * max_slots = 4096 with every protocol slot busy the array was full before the
 * local pool was reached, which is the very failure the pools prevent.
 *
 * The test needs a FULL protocol pool, and that is the only expensive part.
 * It does NOT need 4096 file descriptors: poll() accepts the same fd many
 * times over, and the set builder reads only fd/state/kind. One quiet socket
 * stands in for every protocol slot; one chatty socket carries the local
 * request that must still be seen.
 */
static int g_f62_lines = 0;
static char g_f62_last[32];

static ev_action_t f62_on_line(void *user, authd_slot_t *slot, const uint8_t *line, size_t len)
{
    (void)user; (void)slot;
    g_f62_lines++;
    const size_t n = (len < sizeof g_f62_last - 1u) ? len : sizeof g_f62_last - 1u;
    memcpy(g_f62_last, line, n);
    g_f62_last[n] = '\0';
    return EV_ACTION_CONTINUE;
}

static void test_poll_fairness(void)
{
    /* Registration bounds first: they are what makes the array's own bound
     * unreachable by CONTRACT rather than by coincidence. */
    {
        evloop_t ev;
        static authd_slot_t one[1];
        /* Sized for the OVER-limit call, not for the legal one. evloop_set_local
         * memsets every slot it is given, so a 1-element array claimed as 65
         * would overrun the moment a mutation removes the bound -- and an ASan
         * abort is a weaker verdict than the named refusal this is testing. */
        static authd_slot_t lone[AUTHD_LOCAL_SLOTS_MAX + 1u];
        CHECK(evloop_init(&ev, one, (size_t)AUTHD_SLOTS_MAX + 1u, 5000u, 20000u,
                          on_frame, on_close, NULL) == -1,
              "ev: evloop_init refuses a protocol pool over AUTHD_SLOTS_MAX");
        CHECK(evloop_init(&ev, one, 1u, 5000u, 20000u, on_frame, on_close, NULL) == 0,
              "ev: ...and accepts one at the limit (canary: the check is not always-refuse)");
        CHECK(evloop_set_local(&ev, lone, (size_t)AUTHD_LOCAL_SLOTS_MAX + 1u, f62_on_line) == -1,
              "ev: evloop_set_local refuses a local pool over AUTHD_LOCAL_SLOTS_MAX");
        CHECK(evloop_set_local(&ev, lone, 1u, f62_on_line) == 0,
              "ev: ...and accepts one at the limit");
    }

    authd_slot_t *proto = calloc((size_t)AUTHD_SLOTS_MAX, sizeof *proto);
    authd_slot_t *local = calloc(4u, sizeof *local);
    if (proto == NULL || local == NULL) {
        free(proto); free(local);
        /* A FAIL, not a SKIP (V4-270, F429): a printed SKIP does not reach
         * the exit status, so F62's check vanished and the test still
         * passed. A machine that cannot give ~100 MB to the test of a
         * daemon that needs that much at its maximum is a machine this
         * test should say so on. */
        CHECK(0, "ev: F62 needs ~100 MB for a full protocol pool, and the allocation failed");
        return;
    }

    int quiet[2] = { -1, -1 };
    int chatty[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, quiet) == 0, "ev: F62 quiet socketpair");
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, chatty) == 0, "ev: F62 chatty socketpair");

    evloop_t ev;
    CHECK(evloop_init(&ev, proto, (size_t)AUTHD_SLOTS_MAX, 5000u, 20000u,
                      on_frame, on_close, NULL) == 0, "ev: F62 init at AUTHD_SLOTS_MAX");
    CHECK(evloop_set_local(&ev, local, 4u, f62_on_line) == 0, "ev: F62 local pool registered");

    /* Every protocol slot busy, on one fd that never becomes readable. Only
     * the five scalars the set builder reads are written, so the 24 KB of I/O
     * buffers in each slot stay untouched -- calloc already left them zeroed,
     * which is the state conn_io_reset produces. */
    for (size_t i = 0; i < (size_t)AUTHD_SLOTS_MAX; i++) {
        proto[i].fd = quiet[0];
        proto[i].kind = SLOT_KIND_PROTO;
        proto[i].state = SLOT_ACTIVE;
        proto[i].index = i;
        proto[i].deadline_ms = 1000u * 1000u;
    }
    local[0].fd = chatty[0];
    local[0].kind = SLOT_KIND_LOCAL;
    local[0].state = SLOT_ACTIVE;
    local[0].deadline_ms = 1000u * 1000u;

    g_f62_lines = 0;
    g_f62_last[0] = '\0';
    CHECK(write(chatty[1], "PING\n", 5) == 5, "ev: F62 the local peer sends a request");
    (void)evloop_run_once(&ev, 0, 1000u);

    /* THE check. Before the fix, nspfd hit 4096 inside the protocol pool and
     * the local slot was never appended, so this line never fired. */
    CHECK(g_f62_lines == 1 && strcmp(g_f62_last, "PING") == 0,
          "ev: a local slot is still polled when the protocol pool is full (F62)");

    close(quiet[0]); close(quiet[1]); close(chatty[0]); close(chatty[1]);
    free(proto); free(local);
}

/*
 * Audit finding F219 (V4-137). The daemon's stop waited for the protocol
 * pool alone. A reply is queued by the handler and written on the NEXT turn
 * of the loop, so a SIGTERM that arrived while a site or admin request was
 * being served -- an Argon2id computation is most of that time -- ended the
 * loop with the reply still queued: a recovery code spent and its ticket
 * never delivered, an enrolment committed and the site told nothing.
 *
 * The drain is what the daemon's loop does: stop, then turn until
 * evloop_drained().
 */
static ev_action_t f219_on_line(void *user, authd_slot_t *slot, const uint8_t *line, size_t len)
{
    (void)user; (void)line; (void)len;
    static const char reply[] = "OK ticket=1234\n";
    (void)conn_io_queue(&slot->io, (const uint8_t *)reply, sizeof reply - 1u);
    return EV_ACTION_CONTINUE;
}

static int g_f219_closed = 0;

static void f219_on_close(void *user, authd_slot_t *slot)
{
    (void)user; (void)slot;
    g_f219_closed++;
}

static void test_drain_local(void)
{
    static authd_slot_t proto[2];
    static authd_slot_t local[2];
    evloop_t ev;
    CHECK(evloop_init(&ev, proto, 2u, 5000u, 20000u, on_frame, f219_on_close, NULL) == 0, "drain: init");
    g_f219_closed = 0;
    CHECK(evloop_set_local(&ev, local, 2u, f219_on_line) == 0, "drain: local pool registered");
    CHECK(evloop_drained(&ev) == 0, "drain: a loop that was never stopped is not drained (the canary)");

    int sp[2] = { -1, -1 };
    int idle[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, idle) == 0,
          "drain: socketpairs");
    (void)fcntl(sp[0], F_SETFL, fcntl(sp[0], F_GETFL) | O_NONBLOCK);
    (void)fcntl(idle[0], F_SETFL, fcntl(idle[0], F_GETFL) | O_NONBLOCK);
    /* Two site connections: one mid-request, one idle. */
    local[0].fd = sp[0];
    local[0].kind = SLOT_KIND_LOCAL;
    local[0].state = SLOT_ACTIVE;
    local[0].deadline_ms = 1000u * 1000u;
    local[1].fd = idle[0];
    local[1].kind = SLOT_KIND_LOCAL;
    local[1].state = SLOT_ACTIVE;
    local[1].index = 1u;
    local[1].deadline_ms = 1000u * 1000u;
    ev.local_in_use = 2u;

    CHECK(write(sp[1], "RECOVERY-USE\n", 13) == 13, "drain: the site sends a request");
    (void)evloop_run_once(&ev, 100, 1000u);
    CHECK(conn_io_pending(&local[0].io) > 0u,
          "drain: the handler ran and its reply is queued, not yet written (this test is not vacuous)");

    /* The signal arrives here: after the handler, before the write. */
    evloop_stop(&ev);
    CHECK(evloop_drained(&ev) == 0,
          "drain: a loop with a reply queued for the site is NOT drained (F219)");
    int turns = 0;
    while (!evloop_drained(&ev) && turns < 50) {
        (void)evloop_run_once(&ev, 100, 1001u);
        turns++;
    }
    CHECK(evloop_drained(&ev) == 1 && evloop_local_active(&ev) == 0u && turns <= 3,
          "drain: the drain ends within three turns, with no local connection left");
    evloop_close_all(&ev);          /* what the daemon does after its loop */

    char got[32] = {0};
    const ssize_t n = read(sp[1], got, sizeof got - 1u);
    CHECK(n == 15 && memcmp(got, "OK ticket=1234\n", 15) == 0,
          "drain: the site reads the whole reply that was queued when the daemon was stopped (F219)");
    char end = 0;
    CHECK(read(sp[1], &end, 1) == 0 && read(idle[1], &end, 1) == 0,
          "drain: both local connections are then closed, the idle one with nothing written");
    CHECK(g_f219_closed == 2, "drain: each of the two connections was closed once");
    (void)close(sp[1]);
    (void)close(idle[1]);
}

static void test_memlock(void)
{
    /* The derived need, from literals rather than from the macros the
     * implementation uses -- otherwise a mutation to the formula would move
     * the test's expectation with it and could never be caught. Pinned at
     * the three page sizes Linux ships (F403), so the formula is checked on a
     * host that has only one of them. */
    CHECK(memlock_required_bytes_for(4096u, 1u) == 40960u,
          "memlock: 1 slot on 4 KiB pages needs 40960 B (4096 x 10)");
    CHECK(memlock_required_bytes_for(4096u, 256u) == 10485760u,
          "memlock: the default 256 slots on 4 KiB pages need 10485760 B (10 MiB)");
    CHECK(memlock_required_bytes_for(4096u, 4096u) == 167772160u,
          "memlock: the 4096-slot ceiling on 4 KiB pages needs 167772160 B (160 MiB)");
    CHECK(memlock_required_bytes_for(16384u, 256u) == 41943040u,
          "memlock: 256 slots on 16 KiB pages need 41943040 B (40 MiB; F403)");
    CHECK(memlock_required_bytes_for(65536u, 256u) == 167772160u,
          "memlock: 256 slots on 64 KiB pages need 167772160 B (160 MiB; F403)");
    CHECK(memlock_required_bytes_for(65536u, 4096u) == 2684354560ull,
          "memlock: the ceiling on 64 KiB pages needs 2684354560 B -- past 32 bits, not wrapped");
    CHECK(memlock_required_bytes_for(4096u, 0u) == 0u,
          "memlock: no slots need nothing");

    /* The page is the HOST's (F403). The test reads it itself rather than
     * through memlock_page_bytes(), so a daemon that used a fixed figure is
     * seen on any host whose page is not that figure -- this Mac's 16 KiB
     * among them. */
    const long host_page_l = sysconf(_SC_PAGESIZE);
    if (host_page_l <= 0) {
        printf("SKIP: memlock: sysconf(_SC_PAGESIZE) unavailable on this platform\n");
        return;
    }
    const uint64_t page = (uint64_t)host_page_l;
    CHECK(memlock_page_bytes() == page, "memlock: the page is the host's sysconf(_SC_PAGESIZE) (F403)");
    CHECK(memlock_required_bytes(1u) == page * 10u,
          "memlock: 1 slot needs ten of this host's pages");
    CHECK(memlock_required_bytes(256u) == page * 2560u,
          "memlock: 256 slots need 2560 of this host's pages");
    printf("memlock: this host's page is %llu bytes\n", (unsigned long long)page);

    struct rlimit saved;
    if (getrlimit(RLIMIT_MEMLOCK, &saved) != 0) {
        printf("SKIP: memlock: getrlimit(RLIMIT_MEMLOCK) unavailable on this platform\n");
        return;
    }

    /* Staged at 25.5 slots' worth on THIS host's pages: under 256 slots, over
     * 16, and between 25 and 26 -- whatever the page. */
    const uint64_t per_slot = page * 10u;
    struct rlimit rl = saved;
    const rlim_t want = (rlim_t)(per_slot * 25u + per_slot / 2u);
    if (saved.rlim_max != RLIM_INFINITY && saved.rlim_max < want) {
        printf("SKIP: memlock: hard limit below 25.5 slots; cannot stage the test\n");
        return;
    }
    rl.rlim_cur = want;
    if (setrlimit(RLIMIT_MEMLOCK, &rl) != 0) {
        printf("SKIP: memlock: setrlimit(RLIMIT_MEMLOCK) refused on this platform\n");
        return;
    }

    uint64_t limit = 0u, need = 0u;

    /* PRESENT CANARY: at a slot count the staged limit DOES cover, the very
     * same call must answer OK. Without this, "LOW" below could be true
     * because the check answers LOW unconditionally. */
    CHECK(memlock_check(16u, &limit, &need) == MEMLOCK_OK,
          "memlock: 16 slots fit inside the staged limit (canary: OK is reachable)");
    CHECK(limit == (uint64_t)want, "memlock: the staged limit is reported back");
    CHECK(need == per_slot * 16u, "memlock: 16 slots derive a 16-slot need");

    CHECK(memlock_check(256u, &limit, &need) == MEMLOCK_LOW,
          "memlock: the default 256 slots do NOT fit inside the staged limit");
    CHECK(need == per_slot * 256u, "memlock: the reported need is the 256-slot need");
    CHECK(limit == (uint64_t)want, "memlock: the reported limit is the staged one");

    /* The boundary, both sides: 25.5 slots' worth covers 25 and not 26. */
    CHECK(memlock_check(25u, NULL, NULL) == MEMLOCK_OK,
          "memlock: 25 slots fit in 25.5 slots' worth");
    CHECK(memlock_check(26u, NULL, NULL) == MEMLOCK_LOW,
          "memlock: 26 slots do not");

    /* NULL outputs are accepted -- the daemon's startup path passes both, but
     * nothing should require them. */
    CHECK(memlock_check(1u, NULL, NULL) == MEMLOCK_OK, "memlock: NULL outputs are accepted");

    /* The insufficient case must be LOUD -- the whole point of the line. The
     * ambient limit differs by platform, so this is pinned here by naming the
     * status directly rather than by reading a real daemon's journal. */
    CHECK(memlock_log_level(MEMLOCK_LOW) == AUTHD_LOG_WARN,
          "memlock: a limit below the requirement is logged at WARN");
    CHECK(memlock_log_level(MEMLOCK_OK) == AUTHD_LOG_INFO,
          "memlock: a sufficient limit is logged at INFO");
    CHECK(memlock_log_level(MEMLOCK_UNLIMITED) == AUTHD_LOG_INFO,
          "memlock: an unlimited limit is logged at INFO, not WARN");
    CHECK(memlock_log_level(MEMLOCK_UNKNOWN) == AUTHD_LOG_INFO,
          "memlock: an unknowable limit is logged at INFO, not WARN");

    CHECK(strcmp(memlock_status_name(MEMLOCK_OK), "ok") == 0, "memlock: OK names itself");
    CHECK(strcmp(memlock_status_name(MEMLOCK_LOW), "below-requirement") == 0,
          "memlock: LOW names itself");
    CHECK(strcmp(memlock_status_name(MEMLOCK_UNLIMITED), "unlimited") == 0,
          "memlock: UNLIMITED names itself");
    CHECK(strcmp(memlock_status_name(MEMLOCK_UNKNOWN), "unknown") == 0,
          "memlock: UNKNOWN names itself");

    /* An unlimited limit is not "very large": it is its own answer, and the
     * daemon must not warn about it. Only reachable when the hard limit allows
     * it, which is the common case for a developer shell on macOS. */
    if (saved.rlim_max == RLIM_INFINITY) {
        rl.rlim_cur = RLIM_INFINITY;
        if (setrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
            CHECK(memlock_check(4096u, &limit, &need) == MEMLOCK_UNLIMITED,
                  "memlock: RLIM_INFINITY answers UNLIMITED, not OK");
            CHECK(limit == UINT64_MAX, "memlock: unlimited is reported as UINT64_MAX");
        }
    }

    (void)setrlimit(RLIMIT_MEMLOCK, &saved);
}

/* ------------------------------------------- a table held below its size (F207) */

static void test_slot_cap(void)
{
    enum { NSLOTS = 4 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;

    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK, "cap: listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, on_close, &h) == 0, "cap: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "cap: listener registered");
    CHECK(evloop_set_slot_cap(&ev, 0u) != 0 && evloop_set_slot_cap(&ev, (size_t)NSLOTS + 1u) != 0,
          "cap: a cap of zero or above the table is refused (F207)");
    CHECK(evloop_set_slot_cap(&ev, 2u) == 0, "cap: a table of 4 can be held to 2 (F207)");

    const int a = dial(port), b = dial(port), c = dial(port);
    CHECK(a >= 0 && b >= 0 && c >= 0, "cap: three clients connect");
    (void)PUMP_UNTIL(&ev, 2000, evloop_active(&ev) >= 2u && ev.refused_no_slot >= 1u);
    CHECK(evloop_active(&ev) == 2u,
          "cap: a table held to 2 holds 2 connections of 3 (F207)");
    CHECK(ev.refused_no_slot == 1u,
          "cap: the connection beyond the cap is refused and counted as no-slot (F207)");

    /* Canary: the cap is what refused it. Lifted, the same table takes more. */
    CHECK(evloop_set_slot_cap(&ev, (size_t)NSLOTS) == 0, "cap: the cap can be lifted to the table's size");
    const int d = dial(port), e = dial(port);
    CHECK(d >= 0 && e >= 0, "cap: two more clients connect");
    (void)PUMP_UNTIL(&ev, 2000, evloop_active(&ev) == (size_t)NSLOTS);
    CHECK(evloop_active(&ev) == (size_t)NSLOTS && ev.refused_no_slot == 1u,
          "cap: with the cap lifted the table fills and nothing more is refused (F207, canary)");

    (void)close(a); (void)close(b); (void)close(c); (void)close(d); (void)close(e);
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* ------------------------------ one turn's accepts are bounded (F306) */

static void test_accept_burst(void)
{
    enum { NSLOTS = 40, NCLI = 40 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1, c[NCLI];
    uint16_t port = 0;
    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 64, &lfd, &port) == LISTENER_OK, "burst: listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, on_close, &h) == 0, "burst: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "burst: listener registered");
    int all_ok = 1;
    for (int i = 0; i < NCLI; i++) {
        c[i] = dial(port);
        if (c[i] < 0) { all_ok = 0; }
    }
    CHECK(all_ok, "burst: forty clients are connected and waiting in the listen queue");
    (void)evloop_run_once(&ev, 100, 1000u);
    CHECK(evloop_active(&ev) == (size_t)EVLOOP_ACCEPT_BURST,
          "burst: one turn of the loop accepts EVLOOP_ACCEPT_BURST connections and no more (F306)");
    (void)evloop_run_once(&ev, 100, 1000u);
    CHECK(evloop_active(&ev) == 2u * (size_t)EVLOOP_ACCEPT_BURST,
          "burst: the next turn takes the next EVLOOP_ACCEPT_BURST (F306)");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == (size_t)NCLI);
    CHECK(evloop_active(&ev) == (size_t)NCLI && ev.refused_no_slot == 0u,
          "burst: and every one of the forty is accepted in the end");
    for (int i = 0; i < NCLI; i++) { if (c[i] >= 0) { (void)close(c[i]); } }
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* ------------------- deadlines are acted on when they are due (F728) ----
 *
 * Two things. The daemon asked the loop to wait a second whatever was due,
 * so a connection past its deadline kept its slot for up to a second more:
 * evloop_wait_ms() is what it asks first now. And the loop accepted before
 * it swept, so with every slot held by a connection past its deadline the
 * arrival that woke it was refused. */
static void test_deadline_due(void)
{
    enum { NSLOTS = 2 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1, c[3] = { -1, -1, -1 };
    uint16_t port = 0;
    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 64, &lfd, &port) == LISTENER_OK, "due: listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 500u, 20000u, on_frame, on_close, &h) == 0, "due: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "due: listener registered");
    CHECK(evloop_wait_ms(&ev, 1000u, 1000) == 1000,
          "due: with no connection the wait is the caller's cap (F728)");
    c[0] = dial(port);
    c[1] = dial(port);
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 2u);
    CHECK(c[0] >= 0 && c[1] >= 0 && evloop_active(&ev) == 2u, "due: two silent connections hold both slots");
    CHECK(evloop_wait_ms(&ev, 1000u, 1000) == 500 && evloop_wait_ms(&ev, 1400u, 1000) == 100,
          "due: the wait is the time to the nearest deadline when that is sooner than the cap (F728)");
    CHECK(evloop_wait_ms(&ev, 1400u, 50) == 50, "due: and the cap when the cap is sooner (F728)");
    CHECK(evloop_wait_ms(&ev, 1500u, 1000) == 0 && evloop_wait_ms(&ev, 9000u, 1000) == 0,
          "due: and nothing once a deadline has passed (F728)");
    /* B-10: evloop_wait_ms() clamps against active accept_retry_ms[], and
     * evloop_run_once() clears it once now_ms >= accept_retry_ms[i]. */
    ev.accept_retry_ms[0] = 1100u;
    CHECK(evloop_wait_ms(&ev, 1000u, 1000) == 100 && evloop_wait_ms(&ev, 1100u, 1000) == 0,
          "due: accept_retry_ms bounds evloop_wait_ms (B-10)");
    (void)evloop_run_once(&ev, 0, 1100u);
    CHECK(ev.accept_retry_ms[0] == 0u && evloop_wait_ms(&ev, 1000u, 1000) == 500,
          "due: evloop_run_once clears accept_retry_ms when due, restoring normal wait (B-10)");
    /* Both deadlines are 100 ms past, and a third connection arrives. The
     * turn that accepts it must have the slots to give. */
    c[2] = dial(port);
    const uint64_t refused0 = ev.refused_no_slot, closed0 = ev.closed_deadline;
    int turns = 0;
    while (turns < 2000 && ev.closed_deadline == closed0 && ev.refused_no_slot == refused0) {
        (void)evloop_run_once(&ev, 10, 1600u);
        turns++;
    }
    (void)PUMP_UNTIL(&ev, 1600, evloop_active(&ev) == 1u || ev.refused_no_slot != refused0);
    CHECK(c[2] >= 0 && ev.refused_no_slot == refused0 && ev.closed_deadline == closed0 + 2u && evloop_active(&ev) == 1u,
          "due: with every slot held past its deadline, the connection that arrives is accepted, not refused (F728)");
    for (int i = 0; i < 3; i++) { if (c[i] >= 0) { (void)close(c[i]); } }
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* ------------------- the admin listener is not starved by the site (F307) */

static int g_f308_lines = 0;
static size_t g_f308_len = 0;
static ev_action_t f308_on_line(void *user, authd_slot_t *slot, const uint8_t *line, size_t len)
{
    (void)user; (void)line;
    g_f308_lines++;
    g_f308_len = len;
    static const char reply[] = "OK\n";
    (void)conn_io_queue(&slot->io, (const uint8_t *)reply, sizeof reply - 1u);
    return EV_ACTION_CONTINUE;
}

static int dial_unix_plain(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    (void)snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    if (connect(fd, (const struct sockaddr *)&a, sizeof a) != 0) { (void)close(fd); return -1; }
    return fd;
}

static size_t admin_slots(const authd_slot_t *local, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (local[i].state != SLOT_FREE && local[i].is_admin) { k++; }
    }
    return k;
}

static void test_listener_turns(void)
{
    /* F421 (V4-309) changed what this stages: a site connection may not take
     * the LAST free local slot (it is the administrator's), so a single freed
     * slot is no longer contested -- it is the admin listener's or nobody's.
     * F307's turns are contested when TWO slots are free and both listeners
     * have a peer waiting, and that is staged twice, once with each listener
     * having accepted last. */
    enum { NLOCAL = 5 };
    static authd_slot_t proto[1];
    static authd_slot_t local[NLOCAL];
    evloop_t ev;
    int sfd = -1, afd = -1;
    char dir[] = "/tmp/authd-evl-XXXXXX", spath[64], apath[64];
    CHECK(mkdtemp(dir) != NULL, "turns: a scratch directory for the sockets");
    (void)snprintf(spath, sizeof spath, "%s/site.sock", dir);
    (void)snprintf(apath, sizeof apath, "%s/admin.sock", dir);
    const uid_t me[1] = { geteuid() };
    CHECK(listener_open_unix(spath, 8, LISTENER_MODE_PRIVATE, &sfd) == LISTENER_OK &&
          listener_open_unix(apath, 8, LISTENER_MODE_PRIVATE, &afd) == LISTENER_OK, "turns: site and admin listeners");
    CHECK(evloop_init(&ev, proto, 1u, 5000u, 20000u, on_frame, f219_on_close, NULL) == 0, "turns: init");
    CHECK(evloop_set_local(&ev, local, NLOCAL, f308_on_line) == 0, "turns: a local pool of five");
    /* Registered as the daemon registers them: site first, then admin. */
    CHECK(evloop_add_local_listener(&ev, sfd, me, 1u, 0) == 0 &&
          evloop_add_local_listener(&ev, afd, me, 1u, 1) == 0, "turns: both registered, site first");

    /* Two site connections, then one admin: three held, two free, and the
     * ADMIN listener accepted last. */
    const int s1 = dial_unix_plain(spath), s2 = dial_unix_plain(spath);
    (void)PUMP_UNTIL(&ev, 1000, evloop_local_active(&ev) == 2u);
    const int a0 = dial_unix_plain(apath);
    (void)PUMP_UNTIL(&ev, 1000, evloop_local_active(&ev) == 3u);
    CHECK(s1 >= 0 && s2 >= 0 && a0 >= 0 && evloop_local_active(&ev) == 3u && admin_slots(local, NLOCAL) == 1u,
          "turns: two site connections and one admin are held, the admin accepted last (the canary)");
    /* One peer on each listener, before the loop turns. The admin listener
     * accepted last, so the site's is first: it takes one of the two free
     * slots and the admin's takes the other. A loop that always began with
     * the admin listener would give it the first, and the site's peer would
     * then be looking at the last free slot, which it may not have. */
    const int s3 = dial_unix_plain(spath);
    const int a1 = dial_unix_plain(apath);
    CHECK(s3 >= 0 && a1 >= 0, "turns: a site peer and an admin peer arrive in one turn");
    for (int i = 0; i < 20; i++) { (void)evloop_run_once(&ev, 10, 1000u); }
    CHECK(evloop_local_active(&ev) == 5u && admin_slots(local, NLOCAL) == 2u,
          "turns: and the one after it goes to the site (F307)");

    /* Now with the SITE listener having accepted last. Make room: the second
     * admin goes, a site connection goes, and a new site peer takes one of
     * the two free slots -- the site accepted last, four held, one free. */
    (void)close(a1);
    (void)close(s1);
    (void)PUMP_UNTIL(&ev, 1000, evloop_local_active(&ev) == 3u);
    const int s4 = dial_unix_plain(spath);
    (void)PUMP_UNTIL(&ev, 1000, evloop_local_active(&ev) == 4u);
    CHECK(s4 >= 0 && evloop_local_active(&ev) == 4u && admin_slots(local, NLOCAL) == 1u,
          "turns: three site connections and one admin are held, the site accepted last (the canary)");
    /* F421: a site peer does not take the last free slot, however long it waits. */
    const int s5 = dial_unix_plain(spath);
    for (int i = 0; i < 10; i++) { (void)evloop_run_once(&ev, 10, 1000u); }
    CHECK(s5 >= 0 && evloop_local_active(&ev) == 4u,
          "turns: a site peer is not given the last free local slot (F421)");
    /* A second slot is freed, and an admin peer arrives. Two free, a peer on
     * each listener, the site accepted last: the admin listener is first and
     * takes one; the site's peer is again looking at the last. A loop that
     * always began with the site listener would have given s5 a slot and
     * the admin the other: five held. */
    (void)close(s2);
    for (int i = 0; i < 20; i++) { (void)evloop_run_once(&ev, 10, 1000u); }
    /* s5 was waiting when s2's slot came free, with two free and no admin
     * peer: it takes one. That is the site's turn honestly had; it leaves
     * four held, one free, and the site having accepted last. */
    CHECK(evloop_local_active(&ev) == 4u && admin_slots(local, NLOCAL) == 1u,
          "turns: with two slots free and no admin peer, the waiting site peer is served");
    (void)close(s3);
    (void)PUMP_UNTIL(&ev, 1000, evloop_local_active(&ev) == 3u);
    const int a2 = dial_unix_plain(apath);
    const int s6 = dial_unix_plain(spath);
    CHECK(a2 >= 0 && s6 >= 0, "turns: an admin peer and a site peer arrive in one turn");
    for (int i = 0; i < 20; i++) { (void)evloop_run_once(&ev, 10, 1000u); }
    CHECK(evloop_local_active(&ev) == 4u && admin_slots(local, NLOCAL) == 2u,
          "turns: the freed slot goes to the admin connection, not to the site's next one (F307)");

    (void)close(s4); (void)close(s5); (void)close(s6); (void)close(a0); (void)close(a2);
    evloop_close_all(&ev);
    listener_close(&sfd, spath);
    listener_close(&afd, apath);
    (void)rmdir(dir);
}

/* --------------- a long request from a peer that then hangs up (F308) */

static void test_hangup_long_request(void)
{
    static authd_slot_t proto[1];
    static authd_slot_t local[1];
    static char line[6001];
    evloop_t ev;
    CHECK(evloop_init(&ev, proto, 1u, 5000u, 20000u, on_frame, f219_on_close, NULL) == 0, "hangup: init");
    CHECK(evloop_set_local(&ev, local, 1u, f308_on_line) == 0, "hangup: local pool registered");
    for (int pass = 0; pass < 2; pass++) {
        /* pass 0: 100 bytes, served before this fix too (the canary).
         * pass 1: 6,000 bytes, more than one read. */
        const size_t n = (pass == 0) ? 100u : 6000u;
        int sp[2] = { -1, -1 };
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "hangup: a socketpair");
        (void)fcntl(sp[0], F_SETFL, fcntl(sp[0], F_GETFL) | O_NONBLOCK);
        memset(&local[0], 0, sizeof local[0]);
        conn_io_reset(&local[0].io);
        conn_io_set_mode(&local[0].io, CONN_IO_MODE_LINE);
        local[0].fd = sp[0];
        local[0].kind = SLOT_KIND_LOCAL;
        local[0].state = SLOT_ACTIVE;
        local[0].deadline_ms = 1000u * 1000u;
        ev.local_in_use = 1u;
        memset(line, 'a', n - 1u);
        memcpy(line, "PING x=", 7u);
        line[n - 1u] = '\n';
        g_f308_lines = 0;
        g_f308_len = 0;
        /* The whole request is written, and the peer is gone, before the loop turns. */
        CHECK(write(sp[1], line, n) == (ssize_t)n && close(sp[1]) == 0, "hangup: the peer writes its request and closes");
        for (int i = 0; i < 20 && evloop_local_active(&ev) > 0u; i++) { (void)evloop_run_once(&ev, 10, 1000u); }
        if (pass == 0) {
            CHECK(g_f308_lines == 1 && g_f308_len == n - 1u,
                  "hangup: a short request from a peer that then closed is served (the canary)");
        } else {
            CHECK(g_f308_lines == 1 && g_f308_len == n - 1u,
                  "hangup: a request longer than one read from a peer that then closed is served too (F308)");
        }
        CHECK(evloop_local_active(&ev) == 0u, "hangup: and the slot is then released");
    }
    evloop_close_all(&ev);
}

/* ------------------------------------------- the clock after poll() (F224) */

typedef struct {
    uint64_t now;
    int asked;
} f224_clock_t;

static uint64_t f224_clock(void *ctx)
{
    f224_clock_t *c = ctx;
    c->asked++;
    return c->now;
}

/* evloop_run_once() takes the time as it was BEFORE poll(), and poll() can
 * then sleep for its whole timeout. The daemon's is a second, so a connection
 * accepted late in one had up to a second less than handshake_timeout_ms, and
 * with a timeout under a second its deadline had passed before it was
 * accepted: the shipped daemon at handshake_timeout_ms = 500 refused three
 * logins of five by their arrival time alone. */
static void test_clock_after_poll(void)
{
    enum { NSLOTS = 2 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    f224_clock_t ck = { 0u, 0 };
    int lfd = -1;
    uint16_t port = 0;

    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK, "clock: listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 300u, 20000u, on_frame, on_close, &h) == 0, "clock: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "clock: listener registered");
    CHECK(evloop_set_clock(NULL, f224_clock, &ck) != 0 && evloop_set_clock(&ev, NULL, &ck) != 0,
          "clock: no loop or no clock is refused");

    /* Canary: with no clock registered the argument stands, as every other
     * test in this file relies on. */
    const int a = dial(port);
    CHECK(a >= 0, "clock: a client connects");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
    CHECK(slots[0].opened_ms == 1000u && slots[0].deadline_ms == 1000u + 300u,
          "clock: with no clock registered a deadline counts from the argument (the canary)");
    (void)close(a);
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 0u);

    /* The iteration began at 1000 and poll() returned at 1700. */
    CHECK(evloop_set_clock(&ev, f224_clock, &ck) == 0, "clock: registered");
    ck.now = 1700u;
    const int b = dial(port);
    CHECK(b >= 0, "clock: a second client connects");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
    CHECK(ck.asked >= 1, "clock: the loop asked the clock (F224)");
    CHECK(slots[0].opened_ms == 1700u,
          "clock: a connection is opened at the time poll() returned, not the time it began (F224)");
    CHECK(slots[0].deadline_ms == 1700u + 300u,
          "clock: its handshake deadline counts from the time poll() returned (F224)");
    /* What the stale deadline cost: at 1700 a deadline of 1000 + 300 has
     * passed, so the next turn closed a connection that was 0 ms old. */
    pump_n(&ev, 1000, 3);
    CHECK(evloop_active(&ev) == 1u && ev.closed_deadline == 0u,
          "clock: a connection accepted late in a poll is not closed by a deadline it never had (F224)");
    /* The sweep uses the same answer, in both directions. */
    ck.now = 1999u;
    pump_n(&ev, 5000, 3);
    CHECK(evloop_active(&ev) == 1u && ev.closed_deadline == 0u,
          "clock: one millisecond before its deadline the connection stands, whatever the argument said (F224)");
    ck.now = 2000u;
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 0u);
    CHECK(ev.closed_deadline == 1u,
          "clock: at its deadline by the clock the connection is closed, whatever the argument said (F224)");

    (void)close(b);
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* V4-263 (F399): a signal that arrives during the wait ends the turn; the
 * wait is not begun again with its whole timeout. */
static volatile sig_atomic_t g_f399_signals;
static void f399_handler(int sig) { (void)sig; g_f399_signals++; }

static void test_signal_ends_the_wait(void)
{
    enum { NSLOTS = 2 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;
    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK, "signal: listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 300u, 20000u, on_frame, on_close, &h) == 0, "signal: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "signal: listener registered");

    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = f399_handler;       /* no SA_RESTART: poll() is never restarted anyway */
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGALRM, &sa, &old) == 0, "signal: handler installed");
    g_f399_signals = 0;
    const struct itimerval once = { { 0, 0 }, { 0, 200000 } };   /* one SIGALRM, 200 ms from now */
    struct timeval t0, t1;
    (void)gettimeofday(&t0, NULL);
    CHECK(setitimer(ITIMER_REAL, &once, NULL) == 0, "signal: timer armed");
    const int rc = evloop_run_once(&ev, 3000, 1000u);
    (void)gettimeofday(&t1, NULL);
    const long ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L + (long)(t1.tv_usec - t0.tv_usec) / 1000L;
    CHECK(g_f399_signals == 1, "signal: the signal arrived during the wait (the canary)");
    CHECK(rc == 0, "signal: a wait ended by a signal is a turn with nothing served, not an error (F399)");
    CHECK(ms >= 150L && ms < 2500L,   /* V4-376 (F861): 1500 left 1.3 s for a stalled runner */
          "signal: a signal 200 ms into a 3000 ms wait ends the turn then, not 3000 ms later (F399)");
    (void)sigaction(SIGALRM, &old, NULL);
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* ------------------------------------------------------- descriptors (F205) */

static void test_fdlimit(void)
{
    /* From literals, for test_memlock's reason. */
    CHECK(fdlimit_required(256u, 8u) == 296u,
          "fdlimit: the default 256 + 8 slots need 296 descriptors (32 beside the slots)");
    CHECK(fdlimit_required(4096u, 64u) == 4192u,
          "fdlimit: the 4096 + 64 ceiling needs 4192");
    CHECK(fdlimit_log_level(FDLIMIT_LOW) == AUTHD_LOG_WARN,
          "fdlimit: a limit that is short is logged at WARN");
    CHECK(fdlimit_log_level(FDLIMIT_OK) == AUTHD_LOG_INFO &&
          fdlimit_log_level(FDLIMIT_RAISED) == AUTHD_LOG_INFO &&
          fdlimit_log_level(FDLIMIT_UNKNOWN) == AUTHD_LOG_INFO,
          "fdlimit: every other answer is logged at INFO (canary: WARN is not unconditional)");
    /* F207: how many connections a short limit leaves room for. */
    CHECK(fdlimit_slot_cap(64u, 256u, 8u) == 24u,
          "fdlimit: 64 descriptors leave 24 connections beside 8 local slots and 32 others (F207)");
    CHECK(fdlimit_slot_cap(296u, 256u, 8u) == 256u && fdlimit_slot_cap(UINT64_MAX, 256u, 8u) == 256u,
          "fdlimit: a limit that covers the need caps nothing (F207, canary)");
    CHECK(fdlimit_slot_cap(295u, 256u, 8u) == 255u,
          "fdlimit: one descriptor short is one connection fewer (F207)");
    CHECK(fdlimit_slot_cap(40u, 256u, 8u) == 1u && fdlimit_slot_cap(0u, 256u, 8u) == 1u &&
          fdlimit_slot_cap(41u, 256u, 8u) == 1u,
          "fdlimit: the cap is never below one connection (F207)");

    struct rlimit saved;
    if (getrlimit(RLIMIT_NOFILE, &saved) != 0 ||
        (saved.rlim_max != RLIM_INFINITY && saved.rlim_max < 200u)) {
        printf("SKIP: fdlimit: cannot stage RLIMIT_NOFILE on this platform\n");
        return;
    }
    struct rlimit rl = saved;
    rl.rlim_cur = 100u;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
        printf("SKIP: fdlimit: setrlimit(RLIMIT_NOFILE) refused on this platform\n");
        return;
    }
    uint64_t limit = 0u;
    CHECK(fdlimit_ensure(100u, &limit) == FDLIMIT_OK && limit == 100u,
          "fdlimit: a soft limit equal to the need is OK and reported back (canary)");
    struct rlimit now;
    CHECK(getrlimit(RLIMIT_NOFILE, &now) == 0 && now.rlim_cur == 100u,
          "fdlimit: and a limit that suffices is left as it was");
    CHECK(fdlimit_ensure(101u, &limit) == FDLIMIT_RAISED && limit == 101u,
          "fdlimit: a soft limit one below the need is raised, and says so (F205)");
    CHECK(getrlimit(RLIMIT_NOFILE, &now) == 0 && now.rlim_cur == 101u,
          "fdlimit: the raise is real, and to exactly the need (F205)");
    CHECK(now.rlim_max == saved.rlim_max, "fdlimit: the hard limit is not touched");

    /* A hard limit cannot be given back, so the short one is staged in a
     * child and its answer comes home in the exit status. */
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        struct rlimit hard;
        hard.rlim_cur = 90u;
        hard.rlim_max = 150u;
        if (setrlimit(RLIMIT_NOFILE, &hard) != 0) {
            _exit(77);
        }
        /* The canary first, from a soft limit of 90: a hard limit EQUAL to
         * the need is enough. Then the soft limit is put back to 90 and the
         * need is one more than the hard limit allows. */
        const fdlimit_status_t b = fdlimit_ensure(150u, NULL);
        hard.rlim_cur = 90u;
        if (setrlimit(RLIMIT_NOFILE, &hard) != 0) {
            _exit(77);
        }
        uint64_t lim = 0u;
        const fdlimit_status_t a = fdlimit_ensure(151u, &lim);
        struct rlimit after;
        /* F686 (V4-344): LOW, and as much as the hard limit gives. */
        const int took = (getrlimit(RLIMIT_NOFILE, &after) == 0 && after.rlim_cur == 150u && after.rlim_max == 150u);
        _exit((a == FDLIMIT_LOW ? 1 : 0) | (lim == 150u ? 2 : 0) | (took ? 4 : 0) |
              (b == FDLIMIT_RAISED ? 8 : 0));
    }
    int wst = 0;
    CHECK(pid > 0 && waitpid(pid, &wst, 0) == pid && WIFEXITED(wst), "fdlimit: the child reports");
    if (pid > 0 && WIFEXITED(wst) && WEXITSTATUS(wst) == 77) {
        printf("SKIP: fdlimit: this platform will not lower the hard limit\n");
    } else {
        const int r = WIFEXITED(wst) ? WEXITSTATUS(wst) : 0;
        CHECK((r & 1) != 0, "fdlimit: a hard limit one below the need is LOW (F205)");
        CHECK((r & 2) != 0, "fdlimit: LOW reports the limit now in force, which is the hard limit (F686)");
        CHECK((r & 4) != 0, "fdlimit: LOW raises the soft limit as far as the hard limit allows (F686)");
        CHECK((r & 8) != 0, "fdlimit: a hard limit equal to the need is enough (canary: LOW is not unconditional)");
    }
    (void)setrlimit(RLIMIT_NOFILE, &saved);
}

static int count_in_file(FILE *f, const char *needle)
{
    char line[512];
    int n = 0;
    rewind(f);
    while (fgets(line, sizeof line, f) != NULL) {
        if (strstr(line, needle) != NULL) {
            n++;
        }
    }
    return n;
}

/* A TCP socket made now and connected later: connect() needs no new
 * descriptor, so this process can still be a client after the limit drops. */
static int later_socket(void)
{
    return socket(AF_INET, SOCK_STREAM, 0);
}

static int connect_now(int fd, uint16_t port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return connect(fd, (const struct sockaddr *)&a, sizeof a);
}

static void test_accept_failure(void)
{
    enum { NSLOTS = 4 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;

    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK, "accept: listener");
    CHECK(evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, on_close, &h) == 0, "accept: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "accept: listener registered");

    /* Everything that needs a descriptor is opened BEFORE the limit drops:
     * this process is the client too. What becomes of a queued connection
     * when accept() fails differs -- Linux keeps it queued, macOS drops it --
     * so each step below brings its own connection. */
    FILE *lf = tmpfile();
    const int c1 = later_socket(), c2 = later_socket(), c3 = later_socket();
    CHECK(lf != NULL && c1 >= 0 && c2 >= 0 && c3 >= 0, "accept: a log file and three client sockets");
    if (lf == NULL || c1 < 0 || c2 < 0 || c3 < 0) {
        return;
    }
    authd_log_init(lf, AUTHD_LOG_WARN);

    struct rlimit saved;
    const int probe = dup(0);            /* the lowest free descriptor */
    if (probe >= 0) { (void)close(probe); }
    struct rlimit rl;
    int staged = (probe >= 0 && getrlimit(RLIMIT_NOFILE, &saved) == 0);
    if (staged) {
        rl = saved;
        rl.rlim_cur = (rlim_t)probe;     /* nothing new can be opened */
        staged = (setrlimit(RLIMIT_NOFILE, &rl) == 0);
    }
    if (!staged) {
        printf("SKIP: accept: cannot lower RLIMIT_NOFILE on this platform\n");
        authd_log_init(stderr, AUTHD_LOG_ERROR);
        (void)fclose(lf); (void)close(c1); (void)close(c2); (void)close(c3); (void)close(lfd);
        return;
    }

    CHECK(connect_now(c1, port) == 0, "accept: the first connection is queued");
    (void)PUMP_UNTIL(&ev, 1000, ev.accept_failed >= 1u);
    CHECK(ev.accept_failed == 1u && evloop_active(&ev) == 0u,
          "accept: an accept() with no descriptor left is counted, and takes no slot (F205)");

    CHECK(connect_now(c2, port) == 0, "accept: a second connection is queued behind the failure");
    for (int i = 0; i < 50; i++) {
        (void)evloop_run_once(&ev, 0, 1000u);
        (void)evloop_run_once(&ev, 0, 1099u);
    }
    CHECK(ev.accept_failed == 1u,
          "accept: with a connection waiting, the listener is not tried again before 100 ms -- no spin (F205)");
    (void)PUMP_UNTIL(&ev, 1100, ev.accept_failed >= 2u);
    CHECK(ev.accept_failed == 2u, "accept: at 100 ms it is tried again, once (F205)");
    fflush(lf);
    CHECK(count_in_file(lf, "warn event=accept-failed") == 1,
          "accept: a run of failures is logged once, at WARN, as accept-failed (F205)");

    (void)setrlimit(RLIMIT_NOFILE, &saved);
    CHECK(connect_now(c3, port) == 0, "accept: a third connection, with descriptors back");
    for (int i = 0; i < 20; i++) {
        (void)evloop_run_once(&ev, 0, 1199u);
    }
    CHECK(ev.accepted == 0u, "accept: descriptors back, but still not before the retry time");
    (void)PUMP_UNTIL(&ev, 1200, evloop_active(&ev) >= 1u);
    CHECK(ev.accepted >= 1u && ev.accept_failed == 2u,
          "accept: once a descriptor is free, connections are accepted again -- the canary (F205)");
    CHECK(ev.accept_failing[0] == 0,
          "accept: and the run of failures is over, so the next one will be logged");

    authd_log_init(stderr, AUTHD_LOG_ERROR);
    (void)fclose(lf);
    (void)close(c1); (void)close(c2); (void)close(c3);
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* V4-241, F341: a run of accept() failures ends at the next accept() that
 * succeeds -- whatever becomes of the peer. A peer the listener's uid rule
 * turned away left the run "still going", and the next run of failures,
 * hours later, was never logged: spec 16 says once for each run. */
static void test_accept_run_ends_at_refused_peer(void)
{
    static authd_slot_t slots[2];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    memset(&h, 0, sizeof h);
    char dir[] = "/tmp/authd-evl-XXXXXX", path[64];
    CHECK(mkdtemp(dir) != NULL, "accept-run: a scratch directory for the socket");
    (void)snprintf(path, sizeof path, "%s/ar.sock", dir);
    CHECK(listener_open_unix(path, 8, LISTENER_MODE_PRIVATE, &lfd) == LISTENER_OK, "accept-run: a Unix listener");
    CHECK(evloop_init(&ev, slots, 2, 5000u, 20000u, on_frame, on_close, &h) == 0, "accept-run: init");
    /* Nobody this test can be: every peer is refused by the uid rule. */
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)(getuid() + 1u)) == 0, "accept-run: a listener that admits another uid only");
    ev.accept_failing[0] = 1;            /* a run of failures has been logged */
    int c = dial_unix_small(path, 4096);
    CHECK(c >= 0, "accept-run: a peer connects");
    (void)PUMP_UNTIL(&ev, 1000, ev.closed_peer >= 1u);
    CHECK(ev.closed_peer == 1u && evloop_active(&ev) == 0u,
          "accept-run: the peer is accepted and turned away by the uid rule (not vacuous)");
    CHECK(ev.accept_failing[0] == 0,
          "accept-run: an accept() that succeeded ends the run of failures, though its peer was refused (F341)");
    if (c >= 0) { (void)close(c); }
    /* V4-355 (F746): refused peers are counted every time and SAID at most
     * once a second for a listener. Five more in the same millisecond, then
     * one a second later. */
    { FILE *lf = tmpfile();
      CHECK(lf != NULL, "peer-log: a log file");
      if (lf != NULL) {
          authd_log_init(lf, AUTHD_LOG_WARN);
          int cs[5];
          for (int i = 0; i < 5; i++) { cs[i] = dial_unix_small(path, 4096); }
          (void)PUMP_UNTIL(&ev, 1000, ev.closed_peer >= 6u);
          fflush(lf);
          CHECK(ev.closed_peer == 6u && count_in_file(lf, "warn event=listener-peer-rejected") == 0,
                "peer-log: five more refused peers in the same second are counted and not logged again (F746)");
          const int late = dial_unix_small(path, 4096);
          (void)PUMP_UNTIL(&ev, 2000, ev.closed_peer >= 7u);
          fflush(lf);
          CHECK(ev.closed_peer == 7u && count_in_file(lf, "warn event=listener-peer-rejected") == 1,
                "peer-log: and one a second later is logged (F746)");
          for (int i = 0; i < 5; i++) { if (cs[i] >= 0) { (void)close(cs[i]); } }
          if (late >= 0) { (void)close(late); }
          authd_log_init(stderr, AUTHD_LOG_ERROR);
          (void)fclose(lf);
      } }
    /* V4-356 (F750): the limit is one uid's, not the listener's. The test is
     * one user, so the rule is asked directly, on a listener nothing above
     * used. */
    { const size_t li = 1;
      const uint64_t t = 5000000u;
      CHECK(evloop_peer_reject_may_say(&ev, li, 1000u, t) == 1
            && evloop_peer_reject_may_say(&ev, li, 1000u, t + 1u) == 0,
            "peer-uid: a uid is named once, and not again a millisecond later (F746)");
      CHECK(evloop_peer_reject_may_say(&ev, li, 1001u, t + 1u) == 1,
            "peer-uid: another uid refused in the same second is named too (F750)");
      CHECK(evloop_peer_reject_may_say(&ev, li, UINT64_MAX, t + 1u) == 1
            && evloop_peer_reject_may_say(&ev, li, UINT64_MAX, t + 2u) == 0,
            "peer-uid: a peer whose uid the kernel did not give is one more, limited like the rest (F750)");
      CHECK(evloop_peer_reject_may_say(&ev, li, 1000u, t + 999u) == 0
            && evloop_peer_reject_may_say(&ev, li, 1000u, t + 1000u) == 1
            && evloop_peer_reject_may_say(&ev, li, 1000u, t + 1001u) == 0,
            "peer-uid: the first uid is named again a full second after its last line, and then not for another (F750)");
      /* 1000 (t+1000), 1001 (t+1), none (t+1): five more fill the eight.
       * (The clock given never goes back: the loop's does not.) */
      int filled = 1;
      for (uint64_t u = 2000u; u < 2005u; u++) {
          filled = filled && evloop_peer_reject_may_say(&ev, li, u, t + 1000u) == 1;
      }
      CHECK(filled, "peer-uid: eight different uids are each named at once (F750)");
      CHECK(evloop_peer_reject_may_say(&ev, li, 3000u, t + 1000u) == 0,
            "peer-uid: a ninth within the second is not: eight lines a second for a listener is the bound (F750)");
      CHECK(evloop_peer_reject_may_say(&ev, li, 3000u, t + 1001u) == 1
            && evloop_peer_reject_may_say(&ev, li, 2000u, t + 1001u) == 0
            && evloop_peer_reject_may_say(&ev, li, 3000u, t + 1002u) == 0
            && evloop_peer_reject_may_say(&ev, li, 1000u, t + 1999u) == 0,
            "peer-uid: once the uid named longest ago is a second old the ninth takes ITS place, and no other's (F750)");
      CHECK(evloop_peer_reject_may_say(&ev, 2, 1000u, t + 1001u) == 1,
            "peer-uid: and another listener keeps its own list (F750)");
      /* V4-357 (F759): a listener that is not one has no list to keep; its
       * refusal is said, each time, and nothing is written past the table. */
      CHECK(evloop_peer_reject_may_say(&ev, (size_t)AUTHD_MAX_LISTENERS, 7u, t) == 1
            && evloop_peer_reject_may_say(&ev, (size_t)AUTHD_MAX_LISTENERS, 7u, t) == 1
            && evloop_peer_reject_may_say(NULL, 0, 7u, t) == 1,
            "peer-uid: a listener index past the table, or no loop, is answered and remembers nothing (F759)"); }
    evloop_close_all(&ev);
    listener_close(&lfd, path);
    (void)rmdir(dir);
}

/* V4-241, F342: a frame header that can never be a frame, already in the
 * buffer behind a frame that was served. The header is read when the served
 * frame is dropped, and the connection was poisoned there without a word:
 * no closed-protocol, no count, and the slot kept until the peer sent one
 * more byte or its deadline came. */
static void test_bad_header_behind_a_frame(void)
{
    static authd_slot_t slots[1];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;
    memset(&h, 0, sizeof h);
    h.echo = 1;
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK && port != 0, "bad-header: listener binds");
    CHECK(evloop_init(&ev, slots, 1, 5000u, 20000u, on_frame, on_close, &h) == 0, "bad-header: init");
    CHECK(evloop_add_listener(&ev, lfd, (uid_t)-1) == 0, "bad-header: listener registered");
    FILE *lf = tmpfile();
    CHECK(lf != NULL, "bad-header: a log file");
    if (lf == NULL) { return; }
    authd_log_init(lf, AUTHD_LOG_WARN);
    int c = dial(port);
    CHECK(c >= 0, "bad-header: client connects");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
    /* One good frame, then a header declaring a length of 0, in one write. */
    static const uint8_t two[] = { 0, 0, 0, 5, 'A', 'A', 'A', 'A', 'A', 0, 0, 0, 0 };
    CHECK(write(c, two, sizeof two) == (ssize_t)sizeof two, "bad-header: a frame and an illegal header, back to back");
    uint8_t back[9];
    const size_t got = pump_read(&ev, 1000, c, back, sizeof back);
    CHECK(h.frames == 1 && got == sizeof back && memcmp(back, two, sizeof back) == 0,
          "bad-header: the good frame is served and its reply arrives whole");
    /* The clock does not move and the peer sends nothing more. */
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 0u);
    CHECK(evloop_active(&ev) == 0u,
          "bad-header: an illegal header behind a served frame closes the connection at once, not at its deadline (F342)");
    fflush(lf);
    CHECK(ev.closed_protocol == 1u && count_in_file(lf, "warn event=closed-protocol") == 1,
          "bad-header: and it is counted and logged as closed-protocol, once (F342)");
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    (void)fclose(lf);
    (void)close(c);
    evloop_close_all(&ev);
    listener_close(&lfd, NULL);
}

/* V4-184, F261: a WebSocket Close ends the connection. The daemon echoed
 * the Close and then kept the slot, and the per-address connection count
 * with it, until the peer hung up or a deadline fired: RFC 6455 7.1.1 has
 * the SERVER close the TCP connection first, so a client that follows it
 * waited, and so did the slot. */
#define WSC_SLOTS 4
static void test_ws_close(void)
{
    static authd_slot_t slots[WSC_SLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;
    static const char UPGRADE[] =
        "GET /authd/v1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK && port != 0, "wsclose: listener binds");
    CHECK(evloop_init(&ev, slots, WSC_SLOTS, 600000u, 600000u, on_frame, on_close, &h) == 0, "wsclose: init");
    CHECK(evloop_add_ws_listener(&ev, lfd, NULL, 0, 0) == 0, "wsclose: WebSocket listener registered");

    for (int variant = 0; variant < 5; variant++) {
        h.echo = (variant == 2 || variant == 3);
        const int frames0 = (int)h.frames;
        int c = dial(port);
        CHECK(c >= 0, "wsclose: client connects");
        (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
        CHECK(write(c, UPGRADE, sizeof UPGRADE - 1u) == (ssize_t)(sizeof UPGRADE - 1u), "wsclose: client sends the upgrade");
        uint8_t back[512];
        size_t got = 0;
        for (int i = 0; i < 400 && (got < 4u || memcmp(back + got - 4u, "\r\n\r\n", 4) != 0); i++) {
            (void)evloop_run_once(&ev, 10, 1000);
            struct pollfd pf = { c, POLLIN, 0 };
            if (poll(&pf, 1, 0) == 1) {
                ssize_t r = read(c, back + got, sizeof back - got);
                if (r > 0) { got += (size_t)r; }
            }
        }
        CHECK(got > 12u && memcmp(back, "HTTP/1.1 101", 12) == 0 && evloop_active(&ev) == 1u,
              "wsclose: the upgrade is answered 101 and the slot is held (the canary)");
        /* variant 0: a Close. variant 1: a Ping and a Close in one write.
         * variant 2 (F343): a request and a Close in one write. */
        static const uint8_t PING[]  = { 0x89u, 0x81u, 0, 0, 0, 0, 'A' };
        static const uint8_t CLOSE[] = { 0x88u, 0x82u, 0, 0, 0, 0, 0x03u, 0xe8u };
        static const uint8_t DATA[]  = { 0x82u, 0x89u, 0, 0, 0, 0, 0, 0, 0, 5, 'A', 'A', 'A', 'A', 'A' };
        /* variant 3 (V4-358, F760): TWO requests and a Close in one write.
         * variant 4: the same, to a handler that answers neither. */
        static const uint8_t DATB[]  = { 0x82u, 0x89u, 0, 0, 0, 0, 0, 0, 0, 5, 'B', 'B', 'B', 'B', 'B' };
        uint8_t msg[sizeof DATA + sizeof DATB + sizeof CLOSE];
        size_t ml = 0;
        if (variant == 1) { memcpy(msg, PING, sizeof PING); ml = sizeof PING; }
        if (variant >= 2) { memcpy(msg, DATA, sizeof DATA); ml = sizeof DATA; }
        if (variant >= 3) { memcpy(msg + ml, DATB, sizeof DATB); ml += sizeof DATB; }
        memcpy(msg + ml, CLOSE, sizeof CLOSE); ml += sizeof CLOSE;
        CHECK(write(c, msg, ml) == (ssize_t)ml, "wsclose: client sends its Close");
        /* 300 turns of 10 ms: far inside the ten-minute deadlines above, so
         * only the Close can have released the slot. */
        int released = 0;
        for (int i = 0; i < 300 && !released; i++) {
            (void)evloop_run_once(&ev, 10, 1000);
            released = evloop_active(&ev) == 0u;
        }
        CHECK(released, variant == 0 ? "wsclose: after a Close the slot is released (F261)"
                        : variant == 1 ? "wsclose: after a Ping and a Close in one write the slot is released (F261)"
                        : variant == 2 ? "wsclose: after a request and a Close in one write the slot is released"
                        : variant == 4 ? "wsclose: after two unanswered requests and a Close in one write the slot is released (F760)"
                                       : "wsclose: after two requests and a Close in one write the slot is released (F760)");
        uint8_t tail[64];
        size_t tn = 0;
        int eof = 0;
        for (int i = 0; i < 50 && !eof; i++) {
            struct pollfd pf = { c, POLLIN, 0 };
            if (poll(&pf, 1, 20) == 1) {
                ssize_t r = read(c, tail + tn, sizeof tail - tn);
                if (r == 0) { eof = 1; } else if (r > 0) { tn += (size_t)r; } else { break; }
            }
        }
        static const uint8_t ECHO[] = { 0x88u, 0x02u, 0x03u, 0xe8u };
        static const uint8_t PONG[] = { 0x8au, 0x01u, 'A' };
        if (variant == 0) {
            CHECK(eof && tn == sizeof ECHO && memcmp(tail, ECHO, sizeof ECHO) == 0,
                  "wsclose: the client reads the Close echo and then the end of the connection (F261)");
        } else if (variant == 1) {
            CHECK(eof && tn == sizeof PONG + sizeof ECHO && memcmp(tail, PONG, sizeof PONG) == 0 &&
                      memcmp(tail + sizeof PONG, ECHO, sizeof ECHO) == 0,
                  "wsclose: the client reads the Pong, the Close echo and then the end of the connection (F261, F262)");
        } else if (variant == 3) {
            static const uint8_t REPLIES[] = { 0x82u, 0x09u, 0, 0, 0, 5, 'A', 'A', 'A', 'A', 'A',
                                               0x82u, 0x09u, 0, 0, 0, 5, 'B', 'B', 'B', 'B', 'B' };
            CHECK((int)h.frames - frames0 == 2,
                  "wsclose: two requests sent with a Close in one write are both served (F760)");
            CHECK(eof && tn == sizeof REPLIES + sizeof ECHO && memcmp(tail, REPLIES, sizeof REPLIES) == 0 &&
                      memcmp(tail + sizeof REPLIES, ECHO, sizeof ECHO) == 0,
                  "wsclose: and the client reads both replies, in order, then the Close echo, then the end (F760)");
        } else if (variant == 4) {
            CHECK((int)h.frames - frames0 == 2 && eof && tn == sizeof ECHO && memcmp(tail, ECHO, sizeof ECHO) == 0,
                  "wsclose: two requests that are not answered, sent with a Close, are both served before the echo (F760)");
        } else {
            /* The reply to the request, THEN the echo: RFC 6455 5.5.1 has
             * nothing follow a Close, and a browser drops what does -- the
             * answer to the last thing it asked. */
            static const uint8_t REPLY[] = { 0x82u, 0x09u, 0, 0, 0, 5, 'A', 'A', 'A', 'A', 'A' };
            CHECK(h.frames >= 1 && eof && tn == sizeof REPLY + sizeof ECHO,
                  "wsclose: a request sent with a Close is served, and its reply and the echo both arrive (not vacuous)");
            CHECK(tn == sizeof REPLY + sizeof ECHO && memcmp(tail, REPLY, sizeof REPLY) == 0 &&
                      memcmp(tail + sizeof REPLY, ECHO, sizeof ECHO) == 0,
                  "wsclose: the reply to a request sent with a Close is written before the Close echo, not after it (F343)");
        }
        (void)close(c);
        if (!released) { evloop_stop(&ev); break; }
    }
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* V4-245, F351: the same through the loop. A client that does not wait for
 * the 101 -- the upgrade, a request and a Close in ONE write -- was answered
 * with the reply first and the 101 behind it. */
static void test_ws_pipelined_upgrade(void)
{
    static authd_slot_t slots[WSC_SLOTS];
    evloop_t ev;
    harness_t h;
    int lfd = -1;
    uint16_t port = 0;
    static const char UP[] =
        "GET /authd/v1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    static const uint8_t REQ[]  = { 0x82u, 0x89u, 0, 0, 0, 0, 0, 0, 0, 5, 'B', 'B', 'B', 'B', 'B',
                                    0x88u, 0x82u, 0, 0, 0, 0, 0x03u, 0xe8u };
    static const uint8_t WANT[] = { 0x82u, 0x09u, 0, 0, 0, 5, 'B', 'B', 'B', 'B', 'B',
                                    0x88u, 0x02u, 0x03u, 0xe8u };
    uint8_t msg[sizeof UP - 1u + sizeof REQ], wire[1024];
    size_t wn = 0, hl = 0;
    int eof = 0;

    memset(&h, 0, sizeof h);
    h.echo = 1;
    CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK && port != 0, "wspipe: listener binds");
    CHECK(evloop_init(&ev, slots, WSC_SLOTS, 600000u, 600000u, on_frame, on_close, &h) == 0, "wspipe: init");
    CHECK(evloop_add_ws_listener(&ev, lfd, NULL, 0, 0) == 0, "wspipe: WebSocket listener registered");
    int c = dial(port);
    CHECK(c >= 0, "wspipe: client connects");
    (void)PUMP_UNTIL(&ev, 1000, evloop_active(&ev) == 1u);
    memcpy(msg, UP, sizeof UP - 1u);
    memcpy(msg + sizeof UP - 1u, REQ, sizeof REQ);
    CHECK(write(c, msg, sizeof msg) == (ssize_t)sizeof msg, "wspipe: client sends everything in one write");
    for (int i = 0; i < 400 && !eof; i++) {
        (void)evloop_run_once(&ev, 10, 1000);
        struct pollfd pf = { c, POLLIN, 0 };
        if (poll(&pf, 1, 0) == 1 && wn < sizeof wire) {
            ssize_t r = read(c, wire + wn, sizeof wire - wn);
            if (r == 0) { eof = 1; } else if (r > 0) { wn += (size_t)r; }
        }
    }
    for (size_t i = 0; i + 4u <= wn && hl == 0u; i++) {
        if (memcmp(wire + i, "\r\n\r\n", 4) == 0) { hl = i + 4u; }
    }
    CHECK(h.frames == 1 && eof && evloop_active(&ev) == 0u,
          "wspipe: the request is served and the connection ends (not vacuous)");
    CHECK(wn > 12u && memcmp(wire, "HTTP/1.1 101", 12) == 0,
          "wspipe: an upgrade, a request and a Close in one write are answered with the 101 first (F351)");
    CHECK(hl != 0u && wn - hl == sizeof WANT && memcmp(wire + hl, WANT, sizeof WANT) == 0,
          "wspipe: and then the reply, and then the Close echo (F351)");
    (void)close(c);
    evloop_close_all(&ev);
    (void)close(lfd);
}

/* V4-300 (F515): a failed wall-clock read is not the time. */
static void test_wall_clock(void)
{
    int64_t last = 0;
    uint64_t last_ms = 0;
    CHECK(authd_wall_next(-1, &last, &last_ms, 500u) == -1,
          "wall clock: with no good read yet, a failed one gives no time (the daemon does not start)");
    CHECK(authd_wall_next(1800000000, &last, &last_ms, 1000u) == 1800000000,
          "wall clock: a good read is the time (the control)");
    CHECK(authd_wall_next(-1, &last, &last_ms, 4500u) == 1800000003,
          "wall clock: a failed read keeps the last good time, advanced by the monotonic clock -- not -1, before every expiry (F515)");
    CHECK(authd_wall_next(1800000010, &last, &last_ms, 11000u) == 1800000010 && last == 1800000010 && last_ms == 11000u,
          "wall clock: the next good read replaces it");
    /* B-09: monotonic regression or failure (0u) must not underflow. */
    CHECK(authd_wall_next(-1, &last, &last_ms, 0u) == 1800000010 &&
          authd_wall_next(-1, &last, &last_ms, 10999u) == 1800000010,
          "wall clock: backward or zero monotonic clock returns last good unix time without underflow (B-09)");
}

/* B-04 / F309: loopback TCP listener is capped when a WS listener is present;
 * B-07 / F913: accept-refused-no-slot is throttled to 1 WARN per 1000 ms. */
static void test_v385_tcp_cap_and_refuse_throttle(void)
{
    enum { NSLOTS = 8 };
    static authd_slot_t slots[NSLOTS];
    evloop_t ev;
    harness_t h;
    int tfd = -1, wfd = -1;
    uint16_t tport = 0, wport = 0;
    int fds[4] = { -1, -1, -1, -1 };
    memset(&h, 0, sizeof h);
    CHECK(listener_open_loopback(0, 16, &tfd, &tport) == LISTENER_OK &&
          listener_open_loopback(0, 16, &wfd, &wport) == LISTENER_OK,
          "tcpcap: listeners");
    CHECK(evloop_init(&ev, slots, NSLOTS, 10000u, 10000u, on_frame, on_close, &h) == 0 &&
          evloop_add_listener(&ev, tfd, (uid_t)-1) == 0 &&
          evloop_add_ws_listener(&ev, wfd, NULL, 0u, 0) == 0,
          "tcpcap: init with TCP + WS listeners on 8 slots");

    char *lb = NULL;
    size_t ll = 0;
    FILE *lf = open_memstream(&lb, &ll);
    CHECK(lf != NULL, "tcpcap: log capture");
    authd_log_init(lf, AUTHD_LOG_WARN);

    fds[0] = dial(tport);
    fds[1] = dial(tport);
    (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 2u);
    CHECK(ev.in_use == 2u && ev.tcp_in_use == 2u,
          "tcpcap: two TCP connections take tcp_cap (8 / 4 = 2)");

    fds[2] = dial(tport);
    (void)PUMP_UNTIL(&ev, 1000u, ev.refused_no_slot >= 1u);
    fds[3] = dial(tport);
    (void)PUMP_UNTIL(&ev, 1500u, ev.refused_no_slot >= 2u);
    int wfd_c = dial(tport);
    (void)PUMP_UNTIL(&ev, 2000u, ev.refused_no_slot >= 3u);
    if (wfd_c >= 0) { (void)close(wfd_c); }
    int ws_c = dial(wport);
    (void)PUMP_UNTIL(&ev, 2000u, evloop_active(&ev) == 3u);
    fflush(lf);
    CHECK(ev.refused_no_slot == 3u && ev.tcp_in_use == 2u && ev.in_use == 3u,
          "tcpcap: 3rd+ TCP refused while WS listener still accepts (B-04)");
    size_t n_warn = 0u;
    for (const char *p = lb; p != NULL && (p = strstr(p, "event=accept-refused-no-slot")) != NULL; p += 28u) {
        n_warn++;
    }
    CHECK(n_warn == 2u, "tcpcap: accept-refused-no-slot throttled to 1/s (2 lines for 1000,1500,2000 ms) (B-07)");

    authd_log_init(stderr, AUTHD_LOG_ERROR);
    if (lf != NULL) { fclose(lf); }
    free(lb);
    for (int i = 0; i < 4; i++) { if (fds[i] >= 0) { (void)close(fds[i]); } }
    if (ws_c >= 0) { (void)close(ws_c); }
    evloop_close_all(&ev);
    (void)close(tfd);
    (void)close(wfd);

    /* Control: TCP-only loop (no WS listener) accepts all 8 slots. */
    int t2 = -1, cf[NSLOTS];
    uint16_t p2 = 0;
    CHECK(listener_open_loopback(0, 16, &t2, &p2) == LISTENER_OK &&
          evloop_init(&ev, slots, NSLOTS, 10000u, 10000u, on_frame, on_close, &h) == 0 &&
          evloop_add_listener(&ev, t2, (uid_t)-1) == 0,
          "tcpcap: TCP-only loop init");
    for (int i = 0; i < NSLOTS; i++) { cf[i] = dial(p2); }
    (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == (size_t)NSLOTS);
    CHECK(ev.in_use == (size_t)NSLOTS && ev.refused_no_slot == 0u,
          "tcpcap: control TCP-only loop fills all 8 slots without cap");
    for (int i = 0; i < NSLOTS; i++) { if (cf[i] >= 0) { (void)close(cf[i]); } }
    evloop_close_all(&ev);
    (void)close(t2);
}

/* V4-396 (F309, F609): loopback TCP listener passes 127.0.0.1 through on_addr
 * (admitted, refunded/released cleanly, and refused when exhausted without
 * leaking slots or tcp_in_use), and evloop_pending_replies() counts queued
 * outbound replies across both pools. */
static void test_v396_loopback_ratelimit(void)
{
    enum { NSLOTS = 4, NLOCAL = 2 };
    authd_slot_t slots[NSLOTS], local_slots[NLOCAL];
    authd_conn_t conns[NSLOTS];
    memset(conns, 0, sizeof conns);
    ratelimit_t rl;
    static ratelimit_entry_t rl_entries[RATELIMIT_ENTRIES];
    ratelimit_init(&rl, rl_entries, RATELIMIT_ENTRIES, 60u, 2u, 100u, 2u, 1000u);

    authd_app_t app;
    memset(&app, 0, sizeof app);
    app.conns = conns;
    app.n_conns = NSLOTS;
    app.rl = &rl;
    app.now_ms = 1000u;

    evloop_t ev;
    int tfd = -1;
    uint16_t tport = 0;
    CHECK(listener_open_loopback(0, 16, &tfd, &tport) == LISTENER_OK &&
          evloop_init(&ev, slots, NSLOTS, 10000u, 10000u, on_frame, authd_conn_on_close, &app) == 0 &&
          evloop_set_on_addr(&ev, authd_conn_on_addr) == 0 &&
          evloop_set_local(&ev, local_slots, NLOCAL, f308_on_line) == 0 &&
          evloop_add_listener(&ev, tfd, (uid_t)-1) == 0,
          "v396-tcp: loop with authd_conn_on_addr and loopback limiter init");
    app.ev = &ev;

    /* Unit check for conn_io_set_peer_addr: sets addr without proxy_on. */
    {
        conn_io_t io;
        conn_io_reset(&io);
        conn_io_set_mode(&io, CONN_IO_MODE_FRAME);
        static const authd_addr_t lo = { 4u, { 127u, 0u, 0u, 1u } };
        conn_io_set_peer_addr(&io, &lo);
        const authd_addr_t *got = conn_io_client_addr(&io);
        CHECK(io.proxy_on == 0 && got->family == 4u &&
              got->addr[0] == 127u && got->addr[1] == 0u && got->addr[2] == 0u && got->addr[3] == 1u,
              "v396-tcp: conn_io_set_peer_addr populates addr without setting proxy_on (F309)");
    }

    /* Burst of 2 admitted through on_addr with 127.0.0.1 and addr_settled == 1. */
    int c1 = dial(tport);
    (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 1u);
    int c2 = dial(tport);
    (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 2u);
    int seen_lo = 0;
    size_t admitted = 0u;
    for (size_t i = 0; i < NSLOTS; i++) {
        if (slots[i].state != SLOT_FREE) {
            const authd_addr_t *a = conn_io_client_addr(&slots[i].io);
            if (slots[i].addr_settled && slots[i].addr_admitted && a->family == 4u &&
                a->addr[0] == 127u && a->addr[1] == 0u && a->addr[2] == 0u && a->addr[3] == 1u) {
                seen_lo++;
            }
            if (slots[i].addr_admitted) { admitted++; }
        }
    }
    CHECK(ev.in_use == 2u && ev.tcp_in_use == 2u && seen_lo == 2 && admitted == 2u &&
          ev.closed_refused_addr == 0u,
          "v396-tcp: loopback TCP burst admitted through on_addr as 127.0.0.1 (F309)");

    /* 3rd connection exhausted (burst=2, max_conns=2): refused without leaking slots. */
    int c3 = dial(tport);
    (void)PUMP_UNTIL(&ev, 1000u, ev.closed_refused_addr == 1u);
    CHECK(ev.closed_refused_addr == 1u && ev.in_use == 2u && ev.tcp_in_use == 2u &&
          app.refused_rate == 1u,
          "v396-tcp: 3rd loopback TCP connection refused by on_addr with no slot leak (F309)");
    if (c3 >= 0) { (void)close(c3); }

    /* Refund one token and close both: connections release and refill lets next connect. */
    static const authd_addr_t lo = { 4u, { 127u, 0u, 0u, 1u } };
    static const uint8_t h1[] = { 'd', '1' };
    ratelimit_refund_for(&rl, &lo, h1, sizeof h1, 1000u);
    if (c1 >= 0) { (void)close(c1); }
    if (c2 >= 0) { (void)close(c2); }
    (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 0u);
    CHECK(ev.in_use == 0u && ev.tcp_in_use == 0u,
          "v396-tcp: closed loopback slots decrement in_use and tcp_in_use cleanly (F309)");

    int c4 = dial(tport);
    (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 1u);
    CHECK(ev.in_use == 1u && ev.tcp_in_use == 1u && ev.closed_refused_addr == 1u,
          "v396-tcp: refunded loopback token admits a fresh TCP connection (F309)");

    /* evloop_pending_replies() counts queued replies across both pools (F609). */
    CHECK(evloop_pending_replies(&ev) == 0u,
          "v396-drain: evloop_pending_replies is 0 when nothing is queued (F609)");
    static const uint8_t msg[] = "ERR code=invalid\n";
    authd_slot_t *ls = live_slot(slots, NSLOTS);
    CHECK(ls != NULL && conn_io_queue(&ls->io, msg, sizeof msg - 1u) == CONN_IO_OK &&
          evloop_pending_replies(&ev) == 1u,
          "v396-drain: evloop_pending_replies counts queued proto reply (F609)");
    local_slots[0].state = SLOT_DRAINING;
    conn_io_reset(&local_slots[0].io);
    conn_io_set_mode(&local_slots[0].io, CONN_IO_MODE_LINE);
    CHECK(conn_io_queue(&local_slots[0].io, msg, sizeof msg - 1u) == CONN_IO_OK &&
          evloop_pending_replies(&ev) == 2u,
          "v396-drain: evloop_pending_replies counts queued local and proto replies (F609)");
    conn_io_reset(&local_slots[0].io);
    local_slots[0].state = SLOT_FREE;
    if (ls != NULL) { conn_io_reset(&ls->io); }
    CHECK(evloop_pending_replies(&ev) == 0u,
          "v396-drain: evloop_pending_replies returns to 0 once cleared (F609)");

    if (c4 >= 0) { (void)close(c4); }
    evloop_close_all(&ev);
    (void)close(tfd);
}

/* V4-399 (F910): shorter pre-ClientHello timeout, promotion to hs_deadline_ms
 * on first frame (even with slot->user == NULL), deaf_ms shift of
 * hs_deadline_ms, grace-guarded oldest-silent-slot eviction when pool is full,
 * and no eviction on tcp_cap refusal. */
static void test_v399_pre_hello_and_evict(void)
{
    /* 1. pre_hello_timeout_ms closes silent slot early; first frame promotes
     * deadline to hs_deadline_ms; deaf_ms shifts hs_deadline_ms. */
    {
        enum { NSLOTS = 2 };
        static authd_slot_t slots[NSLOTS];
        evloop_t ev;
        harness_t h;
        int lfd = -1;
        uint16_t port = 0;
        memset(&h, 0, sizeof h);
        CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK &&
              evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, on_close, &h) == 0 &&
              evloop_add_listener(&ev, lfd, (uid_t)-1) == 0,
              "v399-ph: loop init");
        evloop_set_pre_hello_timeout(&ev, 1000u);

        int c1 = dial(port);
        (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 1u);
        CHECK(slots[0].frame_seen == 0 && slots[0].deadline_ms == 2000u &&
              slots[0].hs_deadline_ms == 6000u,
              "v399-ph: silent slot gets pre_hello_timeout_ms with full hs_deadline_ms saved (F910)");

        /* Alive at 1999, closed at 2000. */
        pump_n(&ev, 1999u, 2);
        CHECK(evloop_active(&ev) == 1u,
              "v399-ph: silent slot stays alive 1 ms before pre_hello_timeout_ms (F910)");
        (void)evloop_run_once(&ev, 0, 2000u);
        CHECK(evloop_active(&ev) == 0u && ev.closed_deadline == 1u,
              "v399-ph: silent slot closed at pre_hello_timeout_ms (F910)");
        if (c1 >= 0) { (void)close(c1); }

        /* First frame promotes deadline_ms to hs_deadline_ms (even with slot->user == NULL);
         * deaf_ms before promotion shifts both deadline_ms and hs_deadline_ms, and
         * promotion clears hs_deadline_ms so dead deadlines are not shifted. */
        int c2 = dial(port);
        (void)PUMP_UNTIL(&ev, 3000u, evloop_active(&ev) == 1u);
        CHECK(slots[0].deadline_ms == 4000u && slots[0].hs_deadline_ms == 8000u &&
              slots[0].user == NULL,
              "v399-ph: second silent slot armed at 4000/8000 with NULL user (F910)");

        /* deaf_ms shifts both deadline_ms and hs_deadline_ms before promotion:
         * trigger evloop_note_time() from a handler on a second slot so late_ms
         * is live for that iteration. */
        uint8_t f[4 + 2];
        put_be32(f, 2u);
        memcpy(f + 4, "ch", 2u);
        int c_trig = dial(port);
        (void)PUMP_UNTIL(&ev, 3100u, evloop_active(&ev) == 2u);
        h.note_ev = &ev;
        h.note_ms = 3700u;
        CHECK(write(c_trig, f, sizeof f) == (ssize_t)sizeof f, "v399-ph: send trigger frame");
        (void)PUMP_UNTIL(&ev, 3200u, h.frames == 1);
        h.note_ev = NULL;
        if (c_trig >= 0) { (void)close(c_trig); }
        CHECK(slots[0].deadline_ms == 4500u && slots[0].hs_deadline_ms == 8500u,
              "v399-ph: deaf_ms shifts hs_deadline_ms alongside deadline_ms (F910)");

        CHECK(write(c2, f, sizeof f) == (ssize_t)sizeof f, "v399-ph: send first frame");
        (void)PUMP_UNTIL(&ev, 3200u, h.frames == 2);
        CHECK(slots[0].frame_seen == 1 && slots[0].user == NULL &&
              slots[0].deadline_ms == 8500u && slots[0].hs_deadline_ms == 0u,
              "v399-ph: first frame promotes deadline_ms to hs_deadline_ms without needing slot->user (F910)");

        /* Survives past old pre-hello deadline (4500) and past 8499; closes at 8500. */
        pump_n(&ev, 5000u, 2);
        CHECK(evloop_active(&ev) == 1u,
              "v399-ph: slot that sent a frame survives past pre_hello_timeout_ms (F910)");
        (void)evloop_run_once(&ev, 0, 8499u);
        CHECK(evloop_active(&ev) == 1u,
              "v399-ph: slot survives 1 ms before shifted hs_deadline_ms (F910)");
        (void)evloop_run_once(&ev, 0, 8500u);
        CHECK(evloop_active(&ev) == 0u && ev.closed_deadline == 2u,
              "v399-ph: slot closes at shifted hs_deadline_ms (F910)");
        if (c2 >= 0) { (void)close(c2); }
        evloop_close_all(&ev);
        (void)close(lfd);
    }

    /* 2. Grace-guarded oldest-silent-slot eviction when pool is full. */
    {
        enum { NSLOTS = 2 };
        static authd_slot_t slots[NSLOTS];
        evloop_t ev;
        harness_t h;
        int lfd = -1;
        uint16_t port = 0;
        memset(&h, 0, sizeof h);
        CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK &&
              evloop_init(&ev, slots, NSLOTS, 10000u, 20000u, on_frame, on_close, &h) == 0 &&
              evloop_add_listener(&ev, lfd, (uid_t)-1) == 0,
              "v399-evict: loop init");
        evloop_set_pre_hello_evict(&ev, 1500u);

        char *lb = NULL;
        size_t ll = 0;
        FILE *lf = open_memstream(&lb, &ll);
        CHECK(lf != NULL, "v399-evict: log capture");
        authd_log_init(lf, AUTHD_LOG_WARN);

        /* Slot 0 opened at 1000 (will send frame), slot 1 opened at 1100 (silent). */
        int c0 = dial(port);
        (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 1u);
        int c1 = dial(port);
        (void)PUMP_UNTIL(&ev, 1100u, evloop_active(&ev) == 2u);

        /* Young slots (< 1500 ms) are NOT evicted: c_young at 2499 (slot 0 age 1499) is refused. */
        int c_young = dial(port);
        (void)PUMP_UNTIL(&ev, 2499u, ev.refused_no_slot == 1u);
        CHECK(ev.evicted_pre_hello == 0u && ev.refused_no_slot == 1u,
              "v399-evict: silent slot younger than grace_ms is NOT evicted (F910)");
        if (c_young >= 0) { (void)close(c_young); }

        /* Send a frame on slot 0 so it has frame_seen == 1 (protected even though oldest). */
        uint8_t f[4 + 2];
        put_be32(f, 2u);
        memcpy(f + 4, "hi", 2u);
        CHECK(write(c0, f, sizeof f) == (ssize_t)sizeof f, "v399-evict: send frame on slot 0");
        (void)PUMP_UNTIL(&ev, 1200u, h.frames == 1);
        CHECK(slots[0].frame_seen == 1 && slots[1].frame_seen == 0,
              "v399-evict: slot 0 marked frame_seen, slot 1 still silent (F910)");

        /* At 2600 (slot 1 age = 1500 ms >= grace_ms), slot 1 is evicted; slot 0 is kept. */
        int c2 = dial(port);
        (void)PUMP_UNTIL(&ev, 2600u, ev.evicted_pre_hello == 1u);
        fflush(lf);
        CHECK(ev.evicted_pre_hello == 1u && ev.in_use == 2u &&
              slots[0].fd >= 0 && slots[0].frame_seen == 1 &&
              slots[1].opened_ms == 2600u && slots[1].frame_seen == 0,
              "v399-evict: oldest silent slot past grace evicted; frame_seen slot protected (F910)");
        CHECK(lb != NULL && strstr(lb, "event=evicted-pre-hello slot=1") != NULL,
              "v399-evict: evicted-pre-hello WARN logged for evicted slot (F910)");

        /* If every slot has frame_seen == 1, eviction does not fire. */
        CHECK(write(c2, f, sizeof f) == (ssize_t)sizeof f, "v399-evict: send frame on slot 1");
        (void)PUMP_UNTIL(&ev, 2700u, h.frames == 2);
        int c3 = dial(port);
        (void)PUMP_UNTIL(&ev, 9000u, ev.refused_no_slot == 2u);
        CHECK(ev.evicted_pre_hello == 1u && ev.refused_no_slot == 2u,
              "v399-evict: frame_seen slots are never evicted even past grace_ms (F910)");
        if (c3 >= 0) { (void)close(c3); }

        authd_log_init(stderr, AUTHD_LOG_ERROR);
        if (lf != NULL) { fclose(lf); }
        free(lb);
        if (c0 >= 0) { (void)close(c0); }
        if (c1 >= 0) { (void)close(c1); }
        if (c2 >= 0) { (void)close(c2); }
        evloop_close_all(&ev);
        (void)close(lfd);
    }

    /* 3. tcp_cap refusal does NOT evict a silent WS slot. */
    {
        enum { NSLOTS = 4 };
        static authd_slot_t slots[NSLOTS];
        evloop_t ev;
        harness_t h;
        int tfd = -1, wfd = -1;
        uint16_t tport = 0, wport = 0;
        memset(&h, 0, sizeof h);
        CHECK(listener_open_loopback(0, 8, &tfd, &tport) == LISTENER_OK &&
              listener_open_loopback(0, 8, &wfd, &wport) == LISTENER_OK &&
              evloop_init(&ev, slots, NSLOTS, 10000u, 20000u, on_frame, on_close, &h) == 0 &&
              evloop_add_listener(&ev, tfd, (uid_t)-1) == 0 &&
              evloop_add_ws_listener(&ev, wfd, NULL, 0u, 0) == 0,
              "v399-tcpcap: init");
        evloop_set_pre_hello_evict(&ev, 100u);

        int tc = dial(tport);
        (void)PUMP_UNTIL(&ev, 1000u, ev.tcp_in_use == 1u);
        int wc = dial(wport);
        (void)PUMP_UNTIL(&ev, 1000u, ev.in_use == 2u);
        /* 2nd TCP hits tcp_cap = 4 / 4 = 1 even though pool has free slots and tc is past grace. */
        int tc2 = dial(tport);
        (void)PUMP_UNTIL(&ev, 5000u, ev.refused_no_slot == 1u);
        CHECK(ev.evicted_pre_hello == 0u && ev.tcp_in_use == 1u && ev.in_use == 2u,
              "v399-tcpcap: tcp_cap refusal does NOT evict silent slot (F910)");
        if (tc >= 0) { (void)close(tc); }
        if (tc2 >= 0) { (void)close(tc2); }
        if (wc >= 0) { (void)close(wc); }
        evloop_close_all(&ev);
        (void)close(tfd);
        (void)close(wfd);
    }

    /* 4. Evicting a victim on the same poll turn as its POLLERR/POLLHUP must
     * not kill the newly accepted connection occupying the recycled slot. */
    {
        enum { NSLOTS = 1 };
        static authd_slot_t slots[NSLOTS];
        evloop_t ev;
        harness_t h;
        int lfd = -1;
        uint16_t port = 0;
        memset(&h, 0, sizeof h);
        CHECK(listener_open_loopback(0, 8, &lfd, &port) == LISTENER_OK &&
              evloop_init(&ev, slots, NSLOTS, 10000u, 20000u, on_frame, on_close, &h) == 0 &&
              evloop_add_listener(&ev, lfd, (uid_t)-1) == 0,
              "v399-gen: loop init");
        evloop_set_pre_hello_evict(&ev, 100u);

        int c_old = dial(port);
        (void)PUMP_UNTIL(&ev, 1000u, evloop_active(&ev) == 1u);
        const uint64_t gen_old = slots[0].gen;
        const int victim_fd = slots[0].fd;

        /* Reset victim socket and dial replacement before pumping evloop so
         * both POLLERR/POLLHUP on victim_fd and POLLIN on lfd are ready on the
         * same poll turn. */
        struct linger lg = { 1, 0 };
        (void)setsockopt(c_old, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        (void)close(c_old);
        int c_new = dial(port);
        int both_ready = 0;
        for (int i = 0; i < 50; i++) {
            struct pollfd pf[2];
            pf[0].fd = victim_fd;
            pf[0].events = POLLIN;
            pf[0].revents = 0;
            pf[1].fd = lfd;
            pf[1].events = POLLIN;
            pf[1].revents = 0;
            if (poll(pf, 2, 10) > 0 &&
                (pf[0].revents & (POLLERR | POLLHUP | POLLIN)) != 0 &&
                (pf[1].revents & POLLIN) != 0) {
                both_ready = 1;
                break;
            }
        }
        CHECK(both_ready, "v399-gen: victim hangup/reset and new arrival ready together (F910)");
        (void)evloop_run_once(&ev, 0, 2000u);
        CHECK(ev.evicted_pre_hello == 1u && ev.in_use == 1u &&
              slots[0].state == SLOT_ACTIVE && slots[0].opened_ms == 2000u &&
              slots[0].gen != gen_old && slots[0].gen != 0u,
              "v399-gen: recycled slot ignores victim's stale poll revents (F910)");
        if (c_new >= 0) { (void)close(c_new); }
        evloop_close_all(&ev);
        (void)close(lfd);
    }
}

static int g_v400_work_left = 0;
static int g_v400_steps = 0;
static int g_v400_closed = 0;
static authd_slot_t *g_v400_held_slot = NULL;

static int v400_has_work(void *user)
{
    (void)user;
    return g_v400_work_left > 0;
}

static void v400_idle_step(void *user, uint64_t now_ms)
{
    (void)user; (void)now_ms;
    g_v400_steps++;
    if (g_v400_work_left > 0) {
        g_v400_work_left--;
    }
    if (g_v400_work_left == 0 && g_v400_held_slot != NULL) {
        g_v400_held_slot->held = 0;
        g_v400_held_slot->deadline_ms = now_ms + 2000u;
        (void)conn_io_queue(&g_v400_held_slot->io, (const uint8_t *)"OK\n", 3u);
        g_v400_held_slot = NULL;
    }
}

static ev_action_t v400_on_line(void *user, authd_slot_t *slot, const uint8_t *line, size_t len)
{
    (void)user; (void)len;
    if (line[0] == 'P') {
        (void)conn_io_queue(&slot->io, (const uint8_t *)"PACE\n", 5u);
        slot->reply_not_before_ms = 1250u;
    } else if (line[0] == 'B') {
        g_v400_work_left = 2;
        g_v400_held_slot = slot;
        slot->held = 1;
    } else {
        (void)conn_io_queue(&slot->io, (const uint8_t *)"PONG\n", 5u);
    }
    return EV_ACTION_CONTINUE;
}

static void v400_on_close(void *user, authd_slot_t *slot)
{
    (void)user;
    if (slot == g_v400_held_slot) {
        g_v400_work_left = 0;
        g_v400_held_slot = NULL;
        g_v400_closed++;
    }
}

static uint64_t wall_now_ms(void)
{
    struct timeval tv;
    (void)gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000u + (uint64_t)(tv.tv_usec / 1000);
}

static void test_v400_pacing_and_idle_step(void)
{
    /* 1. reply_not_before_ms holds reply until due, serves other slots
     * concurrently, and avoids POLLHUP busy-spin on disconnected peer. */
    {
        enum { NSLOTS = 2, NLOCAL = 4 };
        static authd_slot_t slots[NSLOTS];
        static authd_slot_t local_slots[NLOCAL];
        evloop_t ev;
        char dir[] = "/tmp/evloop-v400-XXXXXX";
        CHECK(mkdtemp(dir) != NULL, "v400: mkdtemp");
        char sp[256];
        snprintf(sp, sizeof sp, "%s/s.sock", dir);
        int lfd = -1;
        CHECK(listener_open_unix(sp, 8, LISTENER_MODE_PRIVATE, &lfd) == LISTENER_OK &&
              evloop_init(&ev, slots, NSLOTS, 5000u, 20000u, on_frame, v400_on_close, NULL) == 0 &&
              evloop_set_local(&ev, local_slots, NLOCAL, v400_on_line) == 0 &&
              evloop_add_local_listener(&ev, lfd, NULL, 0u, 1) == 0,
              "v400-pace: init");
        evloop_set_idle_step(&ev, v400_has_work, v400_idle_step);

        int c1 = socket(AF_UNIX, SOCK_STREAM, 0), c2 = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        memcpy(a.sun_path, sp, strlen(sp) + 1u);
        CHECK(connect(c1, (struct sockaddr *)&a, sizeof a) == 0 &&
              connect(c2, (struct sockaddr *)&a, sizeof a) == 0,
              "v400-pace: connect");
        (void)fcntl(c1, F_SETFL, O_NONBLOCK);
        (void)fcntl(c2, F_SETFL, O_NONBLOCK);
        (void)PUMP_UNTIL(&ev, 1000u, evloop_local_active(&ev) == 2u);

        CHECK(write(c1, "P\n", 2u) == 2, "v400-pace: send paced request");
        (void)PUMP_UNTIL(&ev, 1000u, local_slots[0].reply_not_before_ms == 1250u ||
                                     local_slots[1].reply_not_before_ms == 1250u);
        CHECK(evloop_wait_ms(&ev, 1000u, 1000) == 250,
              "v400-pace: evloop_wait_ms wakes at reply_not_before_ms (F156)");

        /* Second slot is served immediately while first is held. */
        CHECK(write(c2, "Q\n", 2u) == 2, "v400-pace: send concurrent request");
        char buf[32] = { 0 };
        ssize_t n2 = -1;
        for (int i = 0; i < 50 && n2 <= 0; i++) {
            (void)evloop_run_once(&ev, 5, 1050u);
            n2 = read(c2, buf, sizeof buf - 1u);
        }
        CHECK(n2 == 5 && memcmp(buf, "PONG\n", 5u) == 0,
              "v400-pace: concurrent slot served during reply_not_before_ms hold (F156)");
        CHECK(read(c1, buf, sizeof buf - 1u) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
              "v400-pace: paced reply held before due time (F156)");

        /* Disconnect c1 during hold: poll() must NOT busy-spin on POLLHUP. */
        (void)close(c1);
        const uint64_t t0 = wall_now_ms();
        const int act = evloop_run_once(&ev, 40, 1100u);
        const uint64_t dt = wall_now_ms() - t0;
        CHECK(act == 0 && dt >= 20u,
              "v400-pace: disconnected paced slot skipped by poll() with no POLLHUP spin (F156)");

        /* Once due arrives, paced slot is polled again and closes on hangup
         * while c2 stays open. */
        (void)evloop_run_once(&ev, 5, 1250u);
        (void)evloop_run_once(&ev, 5, 1250u);
        CHECK(evloop_local_active(&ev) == 1u,
              "v400-pace: disconnected paced slot cleaned up once due (F156)");

        (void)close(c2);
        evloop_close_all(&ev);
        (void)close(lfd);
        (void)unlink(sp);
        (void)rmdir(dir);
    }

    /* 2. Held backup slot steps via on_idle_step and notifies on_close. */
    {
        enum { NSLOTS = 2, NLOCAL = 2 };
        static authd_slot_t slots[NSLOTS];
        static authd_slot_t local_slots[NLOCAL];
        evloop_t ev;
        char dir[] = "/tmp/evloop-v400b-XXXXXX";
        CHECK(mkdtemp(dir) != NULL, "v400-idle: mkdtemp");
        char sp[256];
        snprintf(sp, sizeof sp, "%s/s.sock", dir);
        int lfd = -1;
        g_v400_work_left = 0; g_v400_steps = 0; g_v400_closed = 0; g_v400_held_slot = NULL;
        CHECK(listener_open_unix(sp, 8, LISTENER_MODE_PRIVATE, &lfd) == LISTENER_OK &&
              evloop_init(&ev, slots, NSLOTS, 5000u, 2000u, on_frame, v400_on_close, NULL) == 0 &&
              evloop_set_local(&ev, local_slots, NLOCAL, v400_on_line) == 0 &&
              evloop_add_local_listener(&ev, lfd, NULL, 0u, 1) == 0,
              "v400-idle: init");
        evloop_set_idle_step(&ev, v400_has_work, v400_idle_step);

        int c1 = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        memcpy(a.sun_path, sp, strlen(sp) + 1u);
        CHECK(connect(c1, (struct sockaddr *)&a, sizeof a) == 0, "v400-idle: connect");
        (void)fcntl(c1, F_SETFL, O_NONBLOCK);
        (void)PUMP_UNTIL(&ev, 1000u, evloop_local_active(&ev) == 1u);

        CHECK(write(c1, "B\n", 2u) == 2, "v400-idle: send backup");
        (void)PUMP_UNTIL(&ev, 1000u, g_v400_steps >= 1);
        CHECK(g_v400_work_left == 1 && local_slots[0].held == 1 &&
              evloop_wait_ms(&ev, 1000u, 1000) == 0,
              "v400-idle: held slot steps once per turn with 0 wait (F549)");
        (void)evloop_run_once(&ev, 50, 5000u);   /* past idle deadline while held */
        char buf[32] = { 0 };
        ssize_t n = -1;
        for (int i = 0; i < 20 && n <= 0; i++) {
            (void)evloop_run_once(&ev, 5, 5000u);
            n = read(c1, buf, sizeof buf - 1u);
        }
        CHECK(g_v400_steps == 2 && n == 3 && memcmp(buf, "OK\n", 3u) == 0,
              "v400-idle: held slot survives idle sweep and replies OK when done (F549)");

        /* Close while held calls on_close and clears work. */
        CHECK(write(c1, "B\n", 2u) == 2, "v400-idle: send second backup");
        (void)PUMP_UNTIL(&ev, 5000u, g_v400_held_slot != NULL);
        evloop_close_all(&ev);
        CHECK(g_v400_closed == 1 && g_v400_work_left == 0,
              "v400-idle: closing held slot fires on_close and cleans up (F549)");
        (void)close(c1);
        (void)close(lfd);
        (void)unlink(sp);
        (void)rmdir(dir);
    }
}

int main(void)
{
    /* Unbuffered, so every PASS/FAIL line already reported survives even if a
     * later check crashes the process. Under ctest stdout is a pipe and fully
     * buffered, and Linux ASan exits without flushing it: v52's P4 lost its
     * named failure that way on the nightly while macOS kept it. */
    setvbuf(stdout, NULL, _IONBF, 0);
    /* As mldsa-authd does (authd_main.c): a write to a peer that has gone is
     * EPIPE, a status the loop handles, not a signal that ends the process. */
    signal(SIGPIPE, SIG_IGN);
    /* V4-302, F516: F62's check polls more than 4,096 descriptors, and a
     * stock Ubuntu shell's soft limit is 1024, so the check failed on any
     * machine but a CI runner. Raised as the daemon raises its own
     * (fdlimit.c), up to the hard limit; tests that stage a limit of their
     * own still set it themselves. */
    { struct rlimit rl;
      if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 8192u && rl.rlim_cur < rl.rlim_max) {
          rl.rlim_cur = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 8192u) ? 8192u : rl.rlim_max;
          (void)setrlimit(RLIMIT_NOFILE, &rl);
      } }
    if (sodium_init() < 0) {
        printf("FAIL: sodium_init\n");
        return 1;
    }
    /* keep the daemon's own chatter out of the test output */
    authd_log_init(stderr, AUTHD_LOG_ERROR);

    test_config();
    test_conn_io();
    test_evloop();
    test_overdue_before_a_block();
    test_pipelined();
    test_bad_header_behind_a_frame();
    test_accept_run_ends_at_refused_peer();
    test_ws_close();
    test_ws_pipelined_upgrade();
    test_accept_burst();
    test_deadline_due();
    test_listener_turns();
    test_hangup_long_request();
    test_backpressure();
    test_log_hygiene();
    test_poll_fairness();
    test_drain_local();
    test_memlock();
    test_fdlimit();
    test_slot_cap();
    test_accept_failure();
    test_clock_after_poll();
    test_signal_ends_the_wait();

    test_wall_clock();
    test_v385_tcp_cap_and_refuse_throttle();
    test_v396_loopback_ratelimit();
    test_v399_pre_hello_and_evict();
    test_v400_pacing_and_idle_step();
    printf("%s: test_authd_evloop (%d checks)\n", g_fail ? "FAIL" : "PASS", g_checks);
    return g_fail ? 1 : 0;
}
