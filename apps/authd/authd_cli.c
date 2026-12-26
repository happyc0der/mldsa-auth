#include "authd_cli.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <sodium.h>

#include "authd_config.h"
#include "cli_common.h"
#include "authd_secret.h"
#include "authmsg.h"
#include "demo_app.h"
#include "demo_keys.h"
#include "frame.h"
#include "handshake.h"
#include "keyfile.h"
#include "keystore.h"
#include "localapi.h"   /* AUTHD_LIST_MAX */
#include "localcli.h"
#include "mldsa_wrap.h"
#include "net_io.h"
#include "ratelimit.h"
#include "recovery.h"    /* RECOVERY_CODES_MAX */
#include "secure_mem.h"
#include "session.h"
#include "store.h"

/* Exit statuses, the operator's KDF parameters and the shared helpers
 * (join, path_exists, unexpected, need, failed, hexify, read_pass) are in
 * cli_common.h since V4-13a, shared with client_cli.c. */

/* Argon2id for the SERVER's identity, spec 12. The operator's value is in
 * cli_common.h; this one has no user outside this file. */
#define KDF_OPS_SERVER    4u

#define LOCAL_TIMEOUT_MS  10000u
/* F533: BACKUP is the one request whose time grows with the store -- the
 * daemon copies the whole database before it answers. At ten seconds the tool
 * gave up on a large store, printed `timeout` and exited 1 while the daemon
 * finished and kept the file; a script read a failed backup, and its retry
 * to the same name was refused because the file was there. */
#define BACKUP_TIMEOUT_MS 600000u

uint64_t authd_cli_timeout_ms(const char *cmd)
{
    return (cmd != NULL && strcmp(cmd, "BACKUP") == 0) ? (uint64_t)BACKUP_TIMEOUT_MS
                                                       : (uint64_t)LOCAL_TIMEOUT_MS;
}

const char *authd_cli_timeout_hint(const char *cmd)
{
    return (cmd != NULL && strcmp(cmd, "BACKUP") == 0)
               ? "the daemon may still be writing the backup: look at the destination before "
                 "retrying, and verify what is there with audit-verify"
               : NULL;
}

/* Spec 16 fixes these names whatever the server's id happens to be. */
/* A server key an offline command was given and cannot use (F196, V4-112).
 * Spec 13, erratum 51 as read by erratum 82: missing, unsafe, malformed, or
 * not opened by the passphrase is a problem with a file the operator named,
 * 3 -- the daemon's rule for key_path and this file's own rule for the
 * passphrase file (read_pass). Only an internal failure is 1. Before V4-112
 * every one of these was 1, so a script could not tell a wrong --key from a
 * chain that did not verify. */
static int g_key_errno = 0;

static int key_failed(const char *prog, const char *sub, const char *ek, keyfile_status_t ks)
{
    const char *fault = cli_fault_for_keyfile(ks, g_key_errno);
    if (fault != NULL) {
        fprintf(stderr, "%s %s: failed: %s: %s [fault=%s]\n",
                prog, sub, ek, keyfile_status_name(ks), fault);
    } else {
        (void)failed(prog, sub, ek, keyfile_status_name(ks));
    }
    return (ks == KEYFILE_ERR_CRYPTO) ? EX_FAIL : EX_CONFIG;
}

#define SERVER_KEY_NAME  "server.ek"
#define SERVER_PUB_NAME  "server.pub"
#define STORE_NAME       "store.sqlite3"

/* Generates a keypair, seals it as MLDSAEK1 at `ek_path`, and publishes the
 * public half at `pub_path`. The MLDSASK2 image exists ONLY in secure memory:
 * spec Req 10 says no plaintext secret key is written to disk by any daemon or
 * CLI command, which is precisely why demo_keys_generate_files() -- which
 * writes one -- cannot be reused here.
 *
 * `pk_out`, when non-NULL, receives the public key. */
/* Whether the last seal_new_identity wrote the sealed key before it failed
 * (F554): the one case in which a key is left for the operator to remove. */
static int g_seal_left_key;

static int seal_new_identity(const char *prog, const char *sub, const char *ek_path,
                             const char *pub_path, const uint8_t *id, size_t id_len,
                             const char *pass, size_t pass_len, uint32_t ops, uint64_t mem,
                             uint8_t *pk_out)
{
    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    g_seal_left_key = 0;
    if (mldsa_keypair_generate(&kp) != 0) {
        return failed(prog, sub, ek_path, "keypair-generation-failed");
    }
    const size_t img_len = demo_keys_sk2_image_len(id_len);
    uint8_t *img = (img_len > 0u) ? secure_mem_alloc(img_len) : NULL;
    int rc = EX_FAIL;
    if (img == NULL) {
        (void)failed(prog, sub, ek_path, "allocation-failed");
        goto out;
    }
    const demo_keys_status_t bs = demo_keys_build_sk2_image(img, img_len, id, id_len, &kp);
    if (bs != DEMO_KEYS_OK) {
        (void)failed(prog, sub, ek_path, demo_keys_status_name(bs));
        goto out;
    }
    /* V4-108: this seals SERVER keys only (init, keygen-server), and a server
     * key file is version 2: it carries a fresh random root key for the store. */
    const keyfile_status_t ks = keyfile_seal_root(ek_path, img, img_len, NULL, pass, pass_len, ops, mem);
    if (ks != KEYFILE_OK) {
        (void)failed(prog, sub, ek_path, keyfile_status_name(ks));
        goto out;
    }
    const demo_keys_status_t ps = demo_keys_write_public(pub_path, id, id_len, kp.public_key);
    if (ps != DEMO_KEYS_OK) {
        g_seal_left_key = 1;
        (void)failed(prog, sub, pub_path, demo_keys_status_name(ps));
        goto out;
    }
    if (pk_out != NULL) {
        memcpy(pk_out, kp.public_key, MLDSA_PUBLIC_KEY_BYTES);
    }
    rc = EX_OK;
out:
    if (img != NULL) {
        secure_mem_free(img, img_len);
    }
    mldsa_keypair_free(&kp);
    return rc;
}

/* ---- authd_admin: offline subcommands ----------------------------------- */

/* Writes `len` bytes to a new 0600 file, refusing an existing path. */
static int write_secret_file(const char *path, const uint8_t *p, size_t len)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -1;
    }
    size_t off = 0;
    int ok = 1;
    while (off < len) {
        const ssize_t n = write(fd, p + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            ok = 0;
            break;
        }
        off += (size_t)n;
    }
    ok = ok && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (!ok) {
        (void)unlink(path);
        return -1;
    }
    return 0;
}

/* F233: what a failed init left behind, by name. init is not resumable and
 * refuses to run over any of these, so a message that names some of them
 * sends the operator into a second refusal. */
static void init_leftovers(const char *prog, const char *pass_path, const char *ek,
                           const char *pub, const char *db)
{
    const char *paths[4] = { pass_path, ek, pub, db };
    int n = 0;
    for (size_t i = 0; i < 4u; i++) {
        if (paths[i] == NULL || !path_exists(paths[i])) {
            continue;
        }
        if (n == 0) {
            fprintf(stderr, "%s init: left behind: %s", prog, paths[i]);
        } else {
            fprintf(stderr, ", %s", paths[i]);
        }
        n++;
    }
    if (n > 0) {
        fprintf(stderr, " -- remove %s before retrying (init is not resumable)\n", n == 1 ? "it" : "them");
    }
}

/* F660 (V4-341): `store-corrupt` for a file that is not shaped as a store
 * says which object it stopped at. A store someone ran ANALYZE on was refused
 * by V4-339 with that one word and nothing else. */
static void store_say_shape(const char *prog, store_status_t st)
{
    if (st == STORE_ERR_DAMAGED && store_shape_note()[0] != '\0') {
        fprintf(stderr, "%s: the file is not shaped as this build makes a store; the first difference: %s. "
                        "No table, index or row of it was changed\n", prog, store_shape_note());
    }
}

static int cmd_init(int argc, char **argv, const char *prog)
{
    const char *dir = NULL, *id_s = NULL, *pass_path = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--dir") == 0 && has)                  { dir = argv[++i]; }
        else if (strcmp(argv[i], "--server-id") == 0 && has)       { id_s = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { pass_path = argv[++i]; }
        else { return unexpected(prog, "init", argv[i]); }
    }
    const uint8_t *id = NULL;
    size_t id_len = 0;
    if (dir == NULL || id_s == NULL || pass_path == NULL || demo_parse_id(id_s, &id, &id_len) != 0) {
        return need(prog, "init", "--dir DIR --server-id ID --passphrase-file PATH");
    }

    char ek[PATH_MAX], pub[PATH_MAX], db[PATH_MAX];
    if (join(ek, sizeof ek, dir, SERVER_KEY_NAME) != 0 ||
        join(pub, sizeof pub, dir, SERVER_PUB_NAME) != 0 ||
        join(db, sizeof db, dir, STORE_NAME) != 0) {
        return need(prog, "init", "--dir DIR --server-id ID --passphrase-file PATH");
    }

    /* Refuse if ANY of the four already exists, and name which one. (The
     * public key joined the list in V4-109, F195: it was only found after the
     * passphrase and the sealed key had been written.)
     *
     * This is not tidiness. store_open() succeeds on an existing store and
     * derives key_audit = HKDF(root key, store_id, ...); re-running init would
     * seal a NEW random root key and derive it from that, every
     * subsequent audit row would chain under the wrong key, and
     * store_audit_verify() would fail forever -- with nothing reported at the
     * moment of damage. Refusing up front is the only cheap defence. */
    const char *clash = path_exists(ek) ? ek
                      : path_exists(pub) ? pub
                      : path_exists(db) ? db
                      : path_exists(pass_path) ? pass_path : NULL;
    if (clash != NULL) {
        fprintf(stderr, "%s init: refusing: %s already exists (init is not resumable; "
                        "remove the whole directory to start over)\n", prog, clash);
        return EX_FAIL;
    }
    int made_dir = 1;
    if (mkdir(dir, 0700) != 0) {
        if (errno != EEXIST) {
            return failed(prog, "init", dir, "cannot-create-directory");
        }
        made_dir = 0;
    }

    /* Spec 12: the server passphrase is 32 random bytes, delivered by a
     * systemd credential. It is written FIRST and then read BACK through the
     * same reader the daemon uses, and the key is sealed under what the file
     * actually contains.
     *
     * That ordering is load-bearing. The reader strips one trailing newline,
     * so sealing under the in-memory bytes would produce a key the daemon
     * cannot open whenever the last random byte happens to be 0x0A -- one
     * time in 256, reported as success, discovered much later. Reading back
     * is also what makes this command's second Argon2id worth its cost: it
     * verifies the file-to-key binding rather than re-deriving a known
     * answer. */
    uint8_t seed[32];
    randombytes_buf(seed, sizeof seed);
    const int wrote = write_secret_file(pass_path, seed, sizeof seed);
    sodium_memzero(seed, sizeof seed);
    if (wrote != 0) {
        return failed(prog, "init", pass_path, "cannot-write-passphrase-file");
    }

    uint8_t *pass = NULL;
    size_t pass_len = 0;
    int rc = read_pass(prog, "init", pass_path, &pass, &pass_len);
    if (rc != EX_OK) {
        /* F565: the seal has not run, so a key at `ek` is not this run's.
         * F571: nor is a public half, nor a store: neither has been made. */
        init_leftovers(prog, pass_path, NULL, NULL, NULL);
        return rc;
    }

    rc = seal_new_identity(prog, "init", ek, pub, id, id_len, (const char *)pass, pass_len,
                           KDF_OPS_SERVER, KDF_MEM_256MIB, NULL);
    if (rc != EX_OK) {
        authd_secret_free(pass, pass_len);
        /* F560: a key at `ek` that this seal did not write is not this run's
         * to list (one another run made between the check above and the
         * seal). The seal says whether it left one. */
        /* F571: a seal that failed wrote no public half (it is the last
         * thing the seal does), and the store is opened only after it. */
        init_leftovers(prog, pass_path, g_seal_left_key ? ek : NULL, NULL, NULL);
        return rc;
    }

    /* Reopen: proves the sealed file opens with the passphrase AS WRITTEN, and
     * yields the root key the store's audit chain is keyed from (spec 9.2.4). */
    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    uint8_t *kek = secure_mem_alloc(STORE_KEK_BYTES);
    if (kek == NULL) {
        authd_secret_free(pass, pass_len);
        (void)failed(prog, "init", ek, "allocation-failed");
        init_leftovers(prog, pass_path, ek, pub, db);
        return EX_FAIL;
    }
    const keyfile_status_t ks = keyfile_open(ek, id, id_len, (const char *)pass, pass_len, &kp, kek);
    authd_secret_free(pass, pass_len);
    if (ks != KEYFILE_OK) {
        secure_mem_free(kek, STORE_KEK_BYTES);
        (void)failed(prog, "init", ek, keyfile_status_name(ks));
        init_leftovers(prog, pass_path, ek, pub, db);
        return EX_FAIL;
    }
    mldsa_keypair_free(&kp);   /* init needs the root key, not the identity key */

    store_t *store = NULL;
    const store_status_t ss = store_open(db, kek, &store);
    secure_mem_free(kek, STORE_KEK_BYTES);
    if (ss != STORE_OK) {
        fprintf(stderr, "%s init: failed: %s: %s\n", prog, db, store_status_name(ss));
        store_say_shape(prog, ss);
        init_leftovers(prog, pass_path, ek, pub, db);
        return EX_FAIL;
    }
    store_close(store);

    /* store_open creates the database with the CALLER'S umask, and this
     * command runs from an operator's interactive shell where that is
     * typically 022 -- which would leave token hashes, the audit chain and
     * every enrolled public key world-readable. SQLite gives -wal and -shm the
     * main file's mode, so fixing this one fixes all three. */
    char aux[PATH_MAX];
    (void)chmod(db, 0600);
    if (snprintf(aux, sizeof aux, "%s-wal", db) > 0) { (void)chmod(aux, 0600); }
    if (snprintf(aux, sizeof aux, "%s-shm", db) > 0) { (void)chmod(aux, 0600); }

    /* Said only when true: a directory that was already there keeps the mode
     * it had, and this used to print 0700 for it whatever that was (F195). */
    if (made_dir) {
        printf("%s init: created %s (mode 0700)\n", prog, dir);
    } else {
        struct stat ds;
        if (stat(dir, &ds) == 0) {
            printf("%s init: used the existing %s (mode %04o)\n", prog, dir, (unsigned)(ds.st_mode & 07777u));
        }
    }
    printf("%s init: %s (MLDSAEK1, ops=%u mem=%llu, mode 0600)\n", prog, ek,
           (unsigned)KDF_OPS_SERVER, (unsigned long long)KDF_MEM_256MIB);
    printf("%s init: %s (MLDSAPK1) -- pin this in every client\n", prog, pub);
    printf("%s init: %s (mode 0600)\n", prog, db);
    printf("%s init: %s holds the passphrase (mode 0600)\n", prog, pass_path);
    fprintf(stderr, "NOTE: move %s into a systemd credential (systemd-creds encrypt) and\n"
                    "delete the plaintext copy. Losing it makes %s and %s unrecoverable:\n"
                    "there is no escrow and no recovery path.\n", pass_path, ek, db);
    return EX_OK;
}

static int cmd_keygen_server(int argc, char **argv, const char *prog)
{
    const char *key = NULL, *pub = NULL, *id_s = NULL, *pass_path = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--key") == 0 && has)                  { key = argv[++i]; }
        else if (strcmp(argv[i], "--pub") == 0 && has)             { pub = argv[++i]; }
        else if (strcmp(argv[i], "--server-id") == 0 && has)       { id_s = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { pass_path = argv[++i]; }
        else { return unexpected(prog, "keygen-server", argv[i]); }
    }
    const uint8_t *id = NULL;
    size_t id_len = 0;
    if (key == NULL || pub == NULL || id_s == NULL || pass_path == NULL ||
        demo_parse_id(id_s, &id, &id_len) != 0) {
        return need(prog, "keygen-server", "--key PATH --pub PATH --server-id ID --passphrase-file PATH");
    }
    /* F538: one path for both halves passed the check below, since neither
     * existed yet; the key was sealed there, the public half refused to
     * overwrite it, and the message about what was left did not fit. */
    if (strcmp(key, pub) == 0) {
        fprintf(stderr, "%s keygen-server: --key and --pub name the same file; nothing was written\n", prog);
        return EX_USAGE;
    }
    /* F232: both targets are looked at BEFORE a key is made. The key was
     * sealed first and the public half written second, so a --pub that already
     * existed left a secret key with no public key beside it, and a retry was
     * refused on the key the first run had orphaned. */
    {
        const char *clash = path_exists(key) ? key : path_exists(pub) ? pub : NULL;
        if (clash != NULL) {
            fprintf(stderr, "%s keygen-server: refusing: %s already exists; nothing was written\n",
                    prog, clash);
            return EX_FAIL;
        }
    }
    uint8_t *pass = NULL;
    size_t pass_len = 0;
    int rc = read_pass(prog, "keygen-server", pass_path, &pass, &pass_len);
    if (rc != EX_OK) {
        return rc;
    }
    rc = seal_new_identity(prog, "keygen-server", key, pub, id, id_len, (const char *)pass, pass_len,
                           KDF_OPS_SERVER, KDF_MEM_256MIB, NULL);
    authd_secret_free(pass, pass_len);
    if (rc == EX_OK) {
        printf("%s keygen-server: wrote %s (MLDSAEK1, mode 0600) and %s\n", prog, key, pub);
    } else if (g_seal_left_key) {
        /* The public half could not be written after all (a directory that
         * cannot be written to): say what is left, as init does. Not "and
         * --pub is absent" (F547): two spellings of one path pass F538's
         * comparison, --pub is then the key itself, and the sealed key was
         * left with nothing said about it. And not "a key is there" (F554):
         * one another run made between the check above and the seal is not
         * this run's to tell anyone to remove. The seal says whether it
         * wrote one. */
        fprintf(stderr, "%s keygen-server: %s was written and its public half was not; "
                        "remove it before retrying\n", prog, key);
    }
    return rc;
}

static int cmd_migrate_key(int argc, char **argv, const char *prog)
{
    const char *in = NULL, *out = NULL, *id_s = NULL, *pass_path = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--in") == 0 && has)                   { in = argv[++i]; }
        else if (strcmp(argv[i], "--out") == 0 && has)             { out = argv[++i]; }
        else if (strcmp(argv[i], "--id") == 0 && has)              { id_s = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { pass_path = argv[++i]; }
        else { return unexpected(prog, "migrate-key", argv[i]); }
    }
    const uint8_t *id = NULL;
    size_t id_len = 0;
    if (in == NULL || out == NULL || id_s == NULL || pass_path == NULL ||
        demo_parse_id(id_s, &id, &id_len) != 0) {
        return need(prog, "migrate-key", "--id ID --in OLD.sk --out NEW.ek --passphrase-file PATH");
    }
    uint8_t *pass = NULL;
    size_t pass_len = 0;
    int rc = read_pass(prog, "migrate-key", pass_path, &pass, &pass_len);
    if (rc != EX_OK) {
        return rc;
    }
    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    const demo_keys_status_t ls = demo_keys_load_identity(in, id, id_len, &kp);
    if (ls != DEMO_KEYS_OK) {
        authd_secret_free(pass, pass_len);
        return failed(prog, "migrate-key", in, demo_keys_status_name(ls));
    }
    const size_t img_len = demo_keys_sk2_image_len(id_len);
    uint8_t *img = (img_len > 0u) ? secure_mem_alloc(img_len) : NULL;
    rc = EX_FAIL;
    if (img == NULL) {
        (void)failed(prog, "migrate-key", out, "allocation-failed");
        goto done;
    }
    if (demo_keys_build_sk2_image(img, img_len, id, id_len, &kp) != DEMO_KEYS_OK) {
        (void)failed(prog, "migrate-key", out, "image-build-failed");
        goto done;
    }
    {
        const keyfile_status_t ks = keyfile_seal_root(out, img, img_len, NULL, (const char *)pass, pass_len,
                                                      KDF_OPS_SERVER, KDF_MEM_256MIB);
        if (ks != KEYFILE_OK) {
            (void)failed(prog, "migrate-key", out, keyfile_status_name(ks));
            goto done;
        }
    }
    rc = EX_OK;
    /* Spec 12, printed on EVERY success: the source is still there, in the
     * clear, and this command cannot destroy it safely on the operator's
     * behalf -- it does not know what else references it. */
    fprintf(stderr, "WARNING: %s is UNENCRYPTED and was NOT modified. Destroy the plaintext\n"
                    "once %s has been verified -- until then the secret key exists twice,\n"
                    "and the weaker copy is the one that decides your security.\n", in, out);
    printf("%s migrate-key: wrote %s (MLDSAEK1, mode 0600)\n", prog, out);
done:
    if (img != NULL) {
        secure_mem_free(img, img_len);
    }
    mldsa_keypair_free(&kp);
    authd_secret_free(pass, pass_len);
    return rc;
}

static int cmd_rewrap(int argc, char **argv, const char *prog)
{
    const char *in = NULL, *out = NULL, *id_s = NULL, *oldp = NULL, *newp = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--in") == 0 && has)                       { in = argv[++i]; }
        else if (strcmp(argv[i], "--out") == 0 && has)                 { out = argv[++i]; }
        else if (strcmp(argv[i], "--id") == 0 && has)                  { id_s = argv[++i]; }
        else if (strcmp(argv[i], "--old-passphrase-file") == 0 && has) { oldp = argv[++i]; }
        else if (strcmp(argv[i], "--new-passphrase-file") == 0 && has) { newp = argv[++i]; }
        else { return unexpected(prog, "rewrap", argv[i]); }
    }
    const uint8_t *id = NULL;
    size_t id_len = 0;
    if (in == NULL || out == NULL || id_s == NULL || oldp == NULL || newp == NULL ||
        demo_parse_id(id_s, &id, &id_len) != 0) {
        return need(prog, "rewrap",
                    "--id ID --in OLD.ek --out NEW.ek --old-passphrase-file A --new-passphrase-file B");
    }
    uint8_t *pa = NULL, *pb = NULL;
    size_t la = 0, lb = 0;
    int rc = read_pass(prog, "rewrap", oldp, &pa, &la);
    if (rc != EX_OK) {
        return rc;
    }
    rc = read_pass(prog, "rewrap", newp, &pb, &lb);
    if (rc != EX_OK) {
        authd_secret_free(pa, la);
        return rc;
    }
    /* V4-380, F900: said, not refused. A server key's passphrase may be any
     * bytes at all, a carriage return among them; a person's, written by an
     * editor that ends lines CR LF, has one they did not type, and the key
     * then opens from this file and from nothing a prompt can be given
     * (F465, which keygen refuses). This command is also the documented way
     * to change a device key's passphrase, and holds the new one to no
     * policy: that is said too. */
    if (lb > 0u && pb[lb - 1u] == '\r') {
        fprintf(stderr, "%s rewrap: warning: the new passphrase ends in a carriage return (a file with CR LF "
                        "line ends?). The key will open from exactly this file, and not from the same words "
                        "typed at a prompt. If that is not meant, rewrite the file with LF line ends and run "
                        "this again (F900)\n", prog);
    }
    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    uint8_t *img = NULL;
    size_t img_len = 0;
    /* V4-108, F190: the store's audit-MAC and log-pseudonym keys are derived
     * from the key file's root key, and a rewrap carries it over -- so the
     * chain a store already holds verifies under the new passphrase and every
     * idh= stays what it was. A version-1 file (written before V4-108) has no
     * root key: its KEK is what its store is keyed from, keyfile_open returns
     * exactly that, and it becomes the new file's root key. Either way the
     * output is version 2, and no later rewrap changes the store's keys. */
    uint8_t *root = secure_mem_alloc(KEYFILE_ROOT_BYTES);
    if (root == NULL) {
        rc = failed(prog, "rewrap", in, "allocation-failed");
        goto done;
    }
    errno = 0;
    const keyfile_status_t ko = keyfile_open(in, id, id_len, (const char *)pa, la, &kp, root);
    g_key_errno = errno;
    if (ko != KEYFILE_OK) {
        rc = key_failed(prog, "rewrap", in, ko);
        goto done;
    }
    img_len = demo_keys_sk2_image_len(id_len);
    img = (img_len > 0u) ? secure_mem_alloc(img_len) : NULL;
    if (img == NULL || demo_keys_build_sk2_image(img, img_len, id, id_len, &kp) != DEMO_KEYS_OK) {
        rc = failed(prog, "rewrap", out, "image-build-failed");
        goto done;
    }
    {
        /* keyfile_seal publishes with O_EXCL + link(), so --out equal to --in
         * is EXISTS rather than a half-written key. Never in place: an
         * interrupted rewrap must leave the OLD file openable. */
        const keyfile_status_t ks = keyfile_seal_root(out, img, img_len, root, (const char *)pb, lb,
                                                      KDF_OPS_SERVER, KDF_MEM_256MIB);
        if (ks != KEYFILE_OK) {
            rc = failed(prog, "rewrap", out, keyfile_status_name(ks));
            goto done;
        }
    }
    rc = EX_OK;
    printf("%s rewrap: wrote %s (MLDSAEK1 version 2, mode 0600); %s was not modified\n", prog, out, in);
    printf("%s rewrap: the store's audit chain and the journal's pseudonyms carry over: %s holds\n"
           "  the same store root key as %s\n", prog, out, in);
done:
    if (root != NULL) {
        secure_mem_free(root, KEYFILE_ROOT_BYTES);
    }
    if (img != NULL) {
        secure_mem_free(img, img_len);
    }
    mldsa_keypair_free(&kp);
    authd_secret_free(pa, la);
    authd_secret_free(pb, lb);
    return rc;
}

/* ---- authd_admin: online subcommands (clients of admin.sock) ------------ */

/* Sends one request and reports it.
 *
 * The response is printed VERBATIM, and that is a decision rather than
 * laziness: identifiers and labels are hex on the wire, and spec 3.2 calls
 * them attacker-influenced strings that must be escaped anywhere they are
 * displayed. Printing the hex means this tool has no display decoder to get
 * wrong and no terminal-escape hazard at all. `xxd -r -p` decodes one value
 * when an operator wants it.
 *
 * LOCALCLI_OK means a well-formed response arrived, not that the daemon
 * agreed: a refusal is exit 1 with the ERR code named. */
static int local_call(const char *prog, const char *sub, const char *sock,
                      const char *cmd, const char *args)
{
    static char resp[LOCALCLI_RESP_MAX + 1u];
    size_t len = 0;
    const localcli_status_t st = localcli_call(sock, cmd, args, authd_cli_timeout_ms(cmd),
                                               resp, sizeof resp, &len);
    if (st != LOCALCLI_OK) {
        if (st == LOCALCLI_ERR_CONNECT) {
            fprintf(stderr, "%s %s: %s: %s [fault=%s]\n", prog, sub, sock,
                    localcli_status_name(st), CLI_FAULT_CANNOT_CONNECT);
        } else {
            fprintf(stderr, "%s %s: %s: %s\n", prog, sub, sock, localcli_status_name(st));
        }
        if (st == LOCALCLI_ERR_TIMEOUT && authd_cli_timeout_hint(cmd) != NULL) {
            fprintf(stderr, "%s %s: %s\n", prog, sub, authd_cli_timeout_hint(cmd));   /* F533 */
        } else if (st == LOCALCLI_ERR_TIMEOUT) {
            /* F569: for every command, not only BACKUP. The request WAS sent.
             * A daemon that is busy (a long backup) reads it when it is free
             * and carries it out, with nobody left to read the answer; a
             * bare `timeout` read as "nothing happened". */
            fprintf(stderr, "%s %s: the request was sent and not answered in time. A busy daemon (a "
                            "backup in progress) will still carry it out when it is free: check the "
                            "result before running this again\n", prog, sub);
        }
        /* F566: the wait for the daemon to TAKE the connection ended. That
         * is not a reply that never came: nothing was sent, so nothing can
         * have been done, and the hint above (the daemon may still be
         * writing the backup) would be false. */
        if (st == LOCALCLI_ERR_BUSY) {
            fprintf(stderr, "%s %s: the daemon did not take the connection in time: it is busy (a backup "
                            "copies the whole store before anything else is served). Nothing was sent; "
                            "run this again when it is done\n", prog, sub);
        }
        /* F445: `cannot-connect` was all a user outside the socket's
         * permissions was told, word for word what a stopped daemon gives.
         * The two have different remedies; the socket path says which. */
        if (st == LOCALCLI_ERR_CONNECT) {
            struct stat ss;
            if (stat(sock, &ss) != 0) {
                fprintf(stderr, "%s %s: %s\n", prog, sub,
                        (errno == EACCES) ? "its directory cannot be entered as this user: run it as root (sudo)"
                                          : "there is no socket at that path: is the daemon running, and is --socket right?");
            } else if (access(sock, W_OK) != 0 && errno == EACCES) {
                fprintf(stderr, "%s %s: this user may not write to the socket: run it as root (sudo)\n", prog, sub);
            } else {
                fprintf(stderr, "%s %s: nothing is listening there: is the daemon running?\n", prog, sub);
            }
        }
        /* V4-101, F186: the daemon refuses a peer whose uid is not in the
         * socket's allowlist by closing at accept, without a byte -- so the
         * one thing a closed, silent connection most often means is "wrong
         * user", and the bare status said nothing of it. */
        if ((st == LOCALCLI_ERR_IO || st == LOCALCLI_ERR_RESPONSE) && len == 0u) {
            /* V4-206: "it does that to a uid ..." named ONE cause as the
             * cause. A daemon that is stopping closes what it has not served
             * as well, and a command run during `systemctl stop` was told to
             * check its user. Both are said, the likelier first. */
            fprintf(stderr, "%s %s: the daemon closed the connection without answering; it does that "
                            "to a uid that is not in the socket's allowlist (admin_uids for "
                            "admin.sock, site_uids for site.sock) -- check who this runs as -- "
                            "and when it is stopping: check `systemctl is-active mldsa-authd`\n",
                    prog, sub);
        }
        return EX_FAIL;
    }
    char code[64];
    if (localcli_error_code(resp, code, sizeof code)) {
        fprintf(stderr, "%s %s: refused: %s\n", prog, sub, code);
        return EX_FAIL;
    }
    /* F299: a first line that is neither form of spec 8's response is not an
     * agreement. `ERR`, `ERR internal`, an HTTP status line from whatever
     * else listens on that path: each was printed and the command exited 0. */
    if (!localcli_reply_ok(resp)) {
        fprintf(stderr, "%s %s: the reply is not one this protocol has (neither OK nor ERR code=); "
                        "check that --socket names mldsa-authd's admin socket\n", prog, sub);
        return EX_FAIL;
    }
    (void)fwrite(resp, 1u, len, stdout);
    return EX_OK;
}

/* Every online subcommand shares one option loop: --socket plus up to four
 * declared keys. Each key is either sent as hex (an identifier, a label, a
 * reason, a path) or verbatim (a decimal count). */
#define AUTHD_CLI_ID_MAX     64u    /* STORE_ID_MAX; localapi's id_valid */
#define AUTHD_CLI_REASON_MAX 256u   /* localapi's reason[256] */

typedef struct {
    const char *flag;   /* "--user" */
    const char *key;    /* "user" */
    int         hex;    /* 1 = hex-encode the value */
    int         required;
    const char *val;
} opt_t;

static int online(int argc, char **argv, const char *prog, const char *sub,
                  const char *cmd, opt_t *opts, size_t n_opts, const char *usage)
{
    const char *sock = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--socket") == 0 && has) {
            sock = argv[++i];
            continue;
        }
        size_t k = 0;
        for (; k < n_opts; k++) {
            if (strcmp(argv[i], opts[k].flag) == 0 && has) {
                opts[k].val = argv[++i];
                break;
            }
        }
        if (k == n_opts) {
            return unexpected(prog, sub, argv[i]);
        }
    }
    if (sock == NULL) {
        return need(prog, sub, usage);
    }
    for (size_t k = 0; k < n_opts; k++) {
        if (opts[k].required && opts[k].val == NULL) {
            return need(prog, sub, usage);
        }
    }

    /* F300: the daemon's own bounds, named here. It answers every one of
     * these with a bare `malformed`, which says neither which argument nor
     * what the limit is (the shape of F263 and F296). */
    for (size_t k = 0; k < n_opts; k++) {
        if (opts[k].val == NULL) {
            continue;
        }
        const size_t vlen = strlen(opts[k].val);
        if (strcmp(opts[k].key, "user") == 0 || strcmp(opts[k].key, "handle") == 0) {
            int printable = 1;
            for (size_t i = 0; i < vlen; i++) {
                const unsigned char ch = (unsigned char)opts[k].val[i];
                if (ch < 0x20u || ch > 0x7eu) {
                    printable = 0;
                }
            }
            if (vlen < 1u || vlen > AUTHD_CLI_ID_MAX || !printable) {
                fprintf(stderr, "%s %s: %s is 1 to %u bytes of printable ASCII\n", prog, sub,
                        opts[k].flag, (unsigned)AUTHD_CLI_ID_MAX);
                return EX_USAGE;
            }
        } else if (strcmp(opts[k].key, "reason") == 0) {
            if (vlen < 1u || vlen > AUTHD_CLI_REASON_MAX) {
                fprintf(stderr, "%s %s: --reason is 1 to %u bytes\n", prog, sub,
                        (unsigned)AUTHD_CLI_REASON_MAX);
                return EX_USAGE;
            }
        }
    }

    char args[AUTHD_LINE_MAX];
    size_t off = 0;
    for (size_t k = 0; k < n_opts; k++) {
        if (opts[k].val == NULL) {
            continue;
        }
        const size_t vlen = strlen(opts[k].val);
        /* 2*vlen for hex, plus " key=" and a NUL. Refused here rather than
         * truncated: a silently shortened identifier would name a different
         * device. */
        if (off + strlen(opts[k].key) + 2u * vlen + 3u >= sizeof args) {
            fprintf(stderr, "%s %s: %s is too long\n", prog, sub, opts[k].flag);
            return EX_USAGE;
        }
        const int n = snprintf(args + off, sizeof args - off, "%s%s=", (off > 0u) ? " " : "",
                               opts[k].key);
        if (n < 0) {
            return EX_USAGE;
        }
        off += (size_t)n;
        if (opts[k].hex) {
            hexify(args + off, opts[k].val, vlen);
            off += 2u * vlen;
        } else {
            const int m = snprintf(args + off, sizeof args - off, "%s", opts[k].val);
            if (m < 0) {
                return EX_USAGE;
            }
            off += (size_t)m;
        }
    }
    args[off] = '\0';
    return local_call(prog, sub, sock, cmd, args);
}

/* The daemon's id_valid: 1 to 64 bytes, each printable ASCII. */
static int cli_id_in_bounds(const char *v)
{
    size_t n = 0;
    for (; v[n] != '\0'; n++) {
        if ((unsigned char)v[n] < 0x20u || (unsigned char)v[n] > 0x7eu) {
            return 0;
        }
    }
    return n >= 1u && n <= AUTHD_CLI_ID_MAX;
}

/* V4-377 (F870): one body for enroll-operator and enroll-device. `sub` is
 * the subcommand and `cmd` the line it sends: ENROLL-OPERATOR, or ENROLL for
 * a device of an existing user-role account. */
static int cmd_enroll(int argc, char **argv, const char *prog, const char *sub, const char *cmd)
{
    const char *sock = NULL, *user = NULL, *handle = NULL, *pubpath = NULL, *label = NULL, *expect = NULL;
    /* enroll-device only: ENROLL via=site creates the account when there is
     * none and answers the same OK fp= either way, so a mistyped --user
     * silently created a stray account. Check LIST-DEVICES first and require
     * --create to make a new account. */
    const int guard = strcmp(sub, "enroll-device") == 0;
    int create = 0;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--socket") == 0 && has)      { sock = argv[++i]; }
        else if (strcmp(argv[i], "--user") == 0 && has)   { user = argv[++i]; }
        else if (strcmp(argv[i], "--handle") == 0 && has) { handle = argv[++i]; }
        else if (strcmp(argv[i], "--pub") == 0 && has)    { pubpath = argv[++i]; }
        else if (strcmp(argv[i], "--label") == 0 && has)  { label = argv[++i]; }
        else if (strcmp(argv[i], "--expect-fp") == 0 && has) { expect = argv[++i]; }
        else if (guard && strcmp(argv[i], "--create") == 0) { create = 1; }
        else { return unexpected(prog, sub, argv[i]); }
    }
    if (sock == NULL || user == NULL || handle == NULL || pubpath == NULL) {
        return need(prog, sub, guard
                    ? "--socket PATH --user ID --handle H --pub H.pub [--label TEXT] [--expect-fp HEX] [--create]"
                    : "--socket PATH --user ID --handle H --pub H.pub [--label TEXT] [--expect-fp HEX]");
    }
    /* V4-380, F897: the fingerprint the key's owner read out, 64 hex digits
     * in either case. Checked for its form here, before the file is read. */
    if (expect != NULL) {
        size_t n = 0;
        for (; expect[n] != '\0'; n++) {
            const char ch = expect[n];
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) {
                n = 0;
                break;
            }
        }
        if (n != 2u * crypto_hash_sha256_BYTES) {
            fprintf(stderr, "%s %s: --expect-fp is a fingerprint: 64 hexadecimal digits\n", prog, sub);
            return EX_USAGE;
        }
    }
    /* F344: this subcommand reads its own arguments, and F300's bounds
     * never reached it: an empty user, or one with a byte the daemon
     * refuses, was sent and answered `malformed`. */
    if (!cli_id_in_bounds(user)) {
        fprintf(stderr, "%s %s: --user is 1 to %u bytes of printable ASCII\n", prog, sub,
                (unsigned)AUTHD_CLI_ID_MAX);
        return EX_USAGE;
    }
    const uint8_t *hid = NULL;
    size_t hid_len = 0;
    if (demo_parse_id(handle, &hid, &hid_len) != 0) {
        return need(prog, sub, "--handle must be 1-64 of [A-Za-z0-9._-]");
    }
    /* The handle on the command line is the authority, and the file must AGREE
     * with it: demo_keys_load_public compares the id embedded in the MLDSAPK1
     * file against it and returns ID_MISMATCH otherwise.
     *
     * This is the V2-9 rule -- migration must not be the one path that trusts
     * a file's own label -- applied to enrollment. Taking the handle from the
     * file would mean a renamed or swapped .pub silently enrolls a different
     * device under the operator's user. */
    uint8_t pk[MLDSA_PUBLIC_KEY_BYTES];
    const demo_keys_status_t ps = demo_keys_load_public(pubpath, hid, hid_len, pk);
    if (ps != DEMO_KEYS_OK) {
        return failed(prog, sub, pubpath, demo_keys_status_name(ps));
    }
    /* V4-380, F897: what is about to be enrolled, said BEFORE it is sent.
     * The .pub file came from somebody, by mail or a shared folder, and
     * whoever could change it on the way gets their own key enrolled -- as
     * an operator, with enroll-operator. The runbook said to check with the
     * owner that the file is theirs, and neither side had a value to
     * compare until the daemon's `OK fp=` after the fact. The fingerprint
     * is the daemon's: SHA-256 of the 1952-byte public key. The owner gets
     * theirs from their own copy of the file (the runbook gives the
     * command); with --expect-fp a difference ends this run with nothing
     * sent. */
    {
        uint8_t fp[crypto_hash_sha256_BYTES];
        char fp_hex[2u * sizeof fp + 1u];
        (void)crypto_hash_sha256(fp, pk, sizeof pk);
        hexify(fp_hex, fp, sizeof fp);
        fprintf(stderr, "%s %s: the key in %s has the fingerprint\n  %s\n", prog, sub, pubpath, fp_hex);
        if (expect != NULL) {
            char want[2u * sizeof fp + 1u];
            for (size_t i = 0; i < 2u * sizeof fp; i++) {
                const char ch = expect[i];
                want[i] = (ch >= 'A' && ch <= 'F') ? (char)(ch - 'A' + 'a') : ch;
            }
            want[2u * sizeof fp] = '\0';
            if (strcmp(want, fp_hex) != 0) {
                fprintf(stderr, "%s %s: failed: %s: fingerprint-mismatch: this is not the key --expect-fp names. "
                                "Nothing was sent\n", prog, sub, pubpath);
                return EX_FAIL;
            }
        } else {
            fprintf(stderr, "%s %s: compare it with the one its owner reads to you from their own copy, or give "
                            "theirs with --expect-fp and a difference stops the enrolment\n", prog, sub);
        }
    }
    char *pk_hex = (char *)malloc(2u * sizeof pk + 1u);
    if (pk_hex == NULL) {
        return failed(prog, sub, pubpath, "allocation-failed");
    }
    hexify(pk_hex, pk, sizeof pk);

    char args[AUTHD_LINE_MAX];
    char user_hex[2u * 64u + 1u], handle_hex[2u * 64u + 1u], label_hex[2u * 64u + 1u];
    if (strlen(user) > 64u || strlen(handle) > 64u || (label != NULL && strlen(label) > 64u)) {
        free(pk_hex);
        fprintf(stderr, "%s %s: user, handle and label are at most 64 bytes\n", prog, sub);
        return EX_USAGE;
    }
    hexify(user_hex, user, strlen(user));
    hexify(handle_hex, handle, strlen(handle));
    hexify(label_hex, (label != NULL) ? label : "", (label != NULL) ? strlen(label) : 0u);
    if (guard && !create) {
        /* Refuse when the daemon reports zero device rows (revoked included).
         * ERR code=too-many proves >= 25 devices exist, so let ENROLL proceed.
         * On transport/other errors, warn clearly before letting ENROLL speak
         * for itself. This two-request look is a typo guard, not a lock. */
        static char lresp[LOCALCLI_RESP_MAX + 1u];
        char largs[2u * 64u + 8u];
        size_t llen = 0;
        (void)snprintf(largs, sizeof largs, "user=%s", user_hex);
        const localcli_status_t ls = localcli_call(sock, "LIST-DEVICES", largs,
                                                   authd_cli_timeout_ms("LIST-DEVICES"),
                                                   lresp, sizeof lresp, &llen);
        if (ls != LOCALCLI_OK) {
            fprintf(stderr, "%s %s: warning: could not check existing devices for '%s' (%s); continuing\n",
                    prog, sub, user, localcli_status_name(ls));
        } else if (strcmp(lresp, "OK count=0\nEND\n") == 0) {
            free(pk_hex);
            fprintf(stderr, "%s %s: no user '%s' has a device, revoked ones included: this would make a "
                            "NEW account of that name. Check the spelling (list-users shows up to 24 "
                            "accounts); add --create if a new account is what is meant\n", prog, sub, user);
            return EX_FAIL;
        } else if (strncmp(lresp, "ERR ", 4u) == 0 && strcmp(lresp, "ERR code=too-many\n") != 0) {
            fprintf(stderr, "%s %s: warning: LIST-DEVICES check returned an error; continuing\n", prog, sub);
        }
    }
    const int n = snprintf(args, sizeof args, "user=%s handle=%s pk=%s label=%s via=site",
                           user_hex, handle_hex, pk_hex, label_hex);
    free(pk_hex);
    if (n < 0 || (size_t)n >= sizeof args) {
        return failed(prog, sub, pubpath, "request-too-long");
    }
    return local_call(prog, sub, sock, cmd, args);
}

static int cmd_enroll_operator(int argc, char **argv, const char *prog)
{
    return cmd_enroll(argc, argv, prog, "enroll-operator", "ENROLL-OPERATOR");
}

/* V4-377 (F870): a device for an EXISTING user of role `user`, enrolled by
 * the operator from the device's .pub: `ENROLL ... via=site` on the
 * administrative socket, which the daemon has always taken there. Without
 * it, a user whose only device was revoked (which ends their recovery codes,
 * F164) had no way back that the runbook or this tool offered: the site's
 * sign-up answers user-exists, and enroll-operator answers role-mismatch.
 * The daemon refuses an operator (role-mismatch) and a disabled user, as it
 * does for a site. It does NOT refuse a user that does not exist: via=site
 * creates one, here as there. This tool checks LIST-DEVICES first and refuses
 * that without --create. */
static int cmd_enroll_device(int argc, char **argv, const char *prog)
{
    return cmd_enroll(argc, argv, prog, "enroll-device", "ENROLL");
}

/* An absolute path with its empty, `.` and `..` segments taken out, as the
 * kernel would walk it were none of its directories a symbolic link. For the
 * warning below only: nothing is sent or opened by this spelling. `out` holds
 * at least strlen(path) + 2 bytes. */
static void backup_path_as_resolved(const char *path, char *out, size_t cap)
{
    size_t n = 0;
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') { p++; }
        const char *seg = p;
        while (*p != '\0' && *p != '/') { p++; }
        const size_t len = (size_t)(p - seg);
        if (len == 0u || (len == 1u && seg[0] == '.')) {
            continue;
        }
        if (len == 2u && seg[0] == '.' && seg[1] == '.') {
            while (n > 0u && out[n - 1u] != '/') { n--; }
            if (n > 0u) { n--; }
            continue;
        }
        if (n + 1u + len + 1u > cap) {
            break;                       /* cannot be: what is kept is never longer than the path (F637) */
        }
        out[n++] = '/';
        memcpy(out + n, seg, len);
        n += len;
        /* F640 (V4-336): the two names every host with systemd has as links
         * into /run are followed HERE, as the walk reaches them, so that a
         * `..` after one goes where the kernel's would: /var/lock/../x is
         * /run/x, and reducing the spelling first made it /var/x. Neither
         * replacement is longer than what it replaces. */
        if (n == 8u && memcmp(out, "/var/run", 8u) == 0) {
            n = 4u;
            memcpy(out, "/run", 4u);
        } else if (n == 9u && memcmp(out, "/var/lock", 9u) == 0) {
            memcpy(out, "/run/lock", 9u);
        }
    }
    out[n] = '\0';
}

static int cmd_backup(int argc, char **argv, const char *prog)
{
    const char *sock = NULL, *path = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--socket") == 0 && has)    { sock = argv[++i]; }
        else if (strcmp(argv[i], "--path") == 0 && has) { path = argv[++i]; }
        else { return unexpected(prog, "backup", argv[i]); }
    }
    if (sock == NULL || path == NULL) {
        return need(prog, "backup", "--socket PATH --path /absolute/destination");
    }
    /* VACUUM INTO runs inside the DAEMON, so a relative path resolves against
     * the daemon's working directory, not this shell's. Refusing one here is
     * the difference between a backup the operator can find and a file that
     * appears somewhere under the service's root. */
    if (path[0] != '/') {
        fprintf(stderr, "%s backup: --path must be absolute: the daemon resolves it, "
                        "not this shell\n", prog);
        return EX_USAGE;
    }
    char args[AUTHD_LINE_MAX];
    const size_t plen = strlen(path);
    /* V4-218, F296: the daemon holds the path in AUTHD_BACKUP_PATH_MAX bytes
     * and answers a longer one `malformed`, which names nothing. */
    if (plen > AUTHD_BACKUP_PATH_MAX) {
        fprintf(stderr, "%s backup: --path is at most %u bytes\n", prog,
                (unsigned)AUTHD_BACKUP_PATH_MAX);
        return EX_USAGE;
    }
    /* F345: nor any byte outside printable ASCII, for which it has the
     * same one word. */
    for (size_t i = 0; i < plen; i++) {
        if ((unsigned char)path[i] < 0x20u || (unsigned char)path[i] > 0x7eu) {
            fprintf(stderr, "%s backup: --path is printable ASCII only: the daemon refuses any other byte\n", prog);
            return EX_USAGE;
        }
    }
    /* V4-380, F898: the daemon answers this `malformed` too; here it is
     * said why. */
    if (authd_backup_name_is_sidecar(path)) {
        fprintf(stderr, "%s backup: --path must not end in -journal, -wal or -shm: SQLite reads a file of "
                        "that name beside a database as part of it, and a copy written onto the store's "
                        "own would stop every read-only check until the daemon next starts and deletes it\n",
                prog);
        return EX_USAGE;
    }
    if (2u * plen + 8u >= sizeof args) {
        return failed(prog, "backup", path, "request-too-long");
    }
    /* F624 (V4-332): said, not refused -- a daemon run by hand shares /tmp
     * with this shell. Under the shipped unit it does not (PrivateTmp=yes):
     * the daemon wrote the backup into a /tmp of its own, answered OK, and
     * the file was nowhere the operator could see, and gone when the service
     * next stopped. */
    /* F631 (V4-333): as the daemon will resolve it, not as it is spelled --
     * `//tmp/x` and `/var/./tmp/x` went unwarned -- and /run too: the
     * service's runtime directory is the one other place the sandboxed
     * daemon can write, and systemd removes it at every stop. */
    char seen[AUTHD_BACKUP_PATH_MAX + 2u];
    backup_path_as_resolved(path, seen, sizeof seen);
    if (strncmp(seen, "/tmp/", 5u) == 0 || strncmp(seen, "/var/tmp/", 9u) == 0) {
        fprintf(stderr, "%s backup: warning: under the shipped service unit the daemon has a /tmp and a /var/tmp "
                        "of its own (PrivateTmp): a backup written there is not at this path for you, and is "
                        "deleted when the service stops. Use the store's backups/ directory\n", prog);
    } else if (strncmp(seen, "/dev/shm/", 9u) == 0) {
        /* F634: measured under the shipped unit by the runbook's rehearsal
         * (V4-335's CI, two Ubuntus): written, answered OK, there for the
         * operator, there after a restart. And in memory. */
        fprintf(stderr, "%s backup: warning: /dev/shm is memory: the daemon can write there under the shipped "
                        "service unit, and a backup written there is gone when the host restarts. "
                        "Use the store's backups/ directory\n", prog);
    } else if (strncmp(seen, "/run/", 5u) == 0) {
        /* F633: /var/run is /run, and /var/lock is /run/lock, on every host
         * that has systemd; backup_path_as_resolved has followed them. */
        fprintf(stderr, "%s backup: warning: /run is not kept: the service's runtime directory is removed "
                        "whenever the service stops or restarts, and a backup written there goes with it. "
                        "Use the store's backups/ directory\n", prog);
    }
    memcpy(args, "path=", 5u);
    hexify(args + 5u, path, plen);
    return local_call(prog, "backup", sock, "BACKUP", args);
}

/* ---- authd_admin: audit-verify ------------------------------------------ */

/* Re-computes the store's whole audit MAC chain and prints its head.
 *
 * OFFLINE, and that is the point rather than a convenience: spec 9.2 calls the
 * head MAC "detectable from a second trust domain", and until V4-10c
 * store_audit_verify() was reachable from nothing at all -- a deployed
 * operator could not check their own chain, which made the property a claim
 * rather than a control (audit finding F29). Being offline also means it runs
 * against a BACKUP, which is where a tampered chain is most likely to be
 * noticed and least likely to be repairable.
 *
 * It needs the passphrase because the chain is keyed from the root key
 * sealed in the server key file (key_audit = HKDF(root key, store_id,
 * "mldsa-authd/v1/audit-mac")): verifying it without the key would verify
 * nothing. The root key is wiped as soon as the store
 * holds its derived key, exactly as the daemon and `init` do. */
static int cmd_audit_verify(int argc, char **argv, const char *prog)
{
    const char *db = NULL, *ek = NULL, *pass_path = NULL, *server_id = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--store") == 0 && has)            { db = argv[++i]; }
        else if (strcmp(argv[i], "--key") == 0 && has)         { ek = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { pass_path = argv[++i]; }
        else if (strcmp(argv[i], "--server-id") == 0 && has)   { server_id = argv[++i]; }
        else { return unexpected(prog, "audit-verify", argv[i]); }
    }
    const uint8_t *id = NULL;
    size_t id_len = 0;
    if (db == NULL || ek == NULL || pass_path == NULL || server_id == NULL ||
        demo_parse_id(server_id, &id, &id_len) != 0) {
        return need(prog, "audit-verify",
                    "--store store.sqlite3 --key server.ek --passphrase-file PATH "
                    "--server-id ID");
    }

    uint8_t *pass = NULL;
    size_t pass_len = 0;
    int rc = read_pass(prog, "audit-verify", pass_path, &pass, &pass_len);
    if (rc != EX_OK) {
        return rc;
    }

    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    uint8_t *kek = secure_mem_alloc(STORE_KEK_BYTES);
    if (kek == NULL) {
        authd_secret_free(pass, pass_len);
        return failed(prog, "audit-verify", ek, "allocation-failed");
    }
    errno = 0;
    const keyfile_status_t ks = keyfile_open(ek, id, id_len, (const char *)pass, pass_len, &kp, kek);
    g_key_errno = errno;
    authd_secret_free(pass, pass_len);
    if (ks != KEYFILE_OK) {
        secure_mem_free(kek, STORE_KEK_BYTES);
        return key_failed(prog, "audit-verify", ek, ks);
    }
    mldsa_keypair_free(&kp);          /* the root key is all this needs */

    store_t *store = NULL;
    const store_status_t so = store_open_existing(db, kek, &store);
    secure_mem_free(kek, STORE_KEK_BYTES);
    if (so != STORE_OK) {
        const int rf = failed(prog, "audit-verify", db, store_status_name(so));
        store_say_shape(prog, so);
        return rf;
    }

    /* The verdict, the count and the head all come from ONE walk of the chain
     * (F230). They used to be three statements: the count was the table's
     * last seq, so a failure read "FAILED after <the whole chain> entries"
     * wherever it had stopped; a count that could not be read was printed as
     * 0, with the note that the store had recorded nothing; and beside a
     * running daemon the head could belong to an earlier entry than the count
     * printed with it. */
    uint8_t head[STORE_AUDIT_MAC_BYTES], stored[STORE_AUDIT_MAC_BYTES];
    int64_t entries = 0;
    const store_status_t vv = store_audit_verify_report(store, &entries, head);
    const store_status_t hv = (vv != STORE_OK) ? store_audit_head_mac(store, stored) : STORE_OK;
    store_close(store);

    char hex[2u * STORE_AUDIT_MAC_BYTES + 1u];
    if (vv != STORE_OK) {
        /* The STORED head is printed on failure: an operator comparing it with
         * the one they recorded yesterday learns whether the chain was
         * truncated or rewritten, which the verdict alone does not say. */
        if (hv == STORE_OK) {
            sodium_bin2hex(hex, sizeof hex, stored, sizeof stored);
            printf("%s audit-verify: head=%s\n", prog, hex);
        }
        sodium_memzero(head, sizeof head);
        sodium_memzero(stored, sizeof stored);
        if (vv != STORE_ERR_CORRUPT) {
            return failed(prog, "audit-verify", db, store_status_name(vv));   /* the store, not the chain */
        }
        fprintf(stderr, "%s audit-verify: FAILED at entry %lld: the %lld before it verify: %s: %s\n",
                prog, (long long)(entries + 1), (long long)entries, db, store_status_name(vv));
        /* F446: with no entry verified the likelier cause is the key, not
         * the chain: a backup checked with another store's server.ek fails
         * here at entry 1, every backup alike. */
        if (entries == 0) {
            fprintf(stderr, "%s audit-verify: no entry verified: if every store fails here, --key is not "
                            "the server key these stores were written with\n", prog);
        }
        return EX_FAIL;
    }
    sodium_bin2hex(hex, sizeof hex, head, sizeof head);
    printf("%s audit-verify: head=%s\n", prog, hex);
    printf("%s audit-verify: the audit chain verifies (%lld entries)\n",
           prog, (long long)entries);
    if (entries == 0) {
        fprintf(stderr, "%s audit-verify: NOTE: the chain is empty, so it verifies "
                        "trivially -- this store has recorded nothing yet\n", prog);
    }
    sodium_memzero(head, sizeof head);
    return EX_OK;
}

/* ---- authd_admin pseudonym ----------------------------------------------- */

/* The `idh=` a daemon running with log_identities = hashed writes for one
 * identifier (a user id or a device handle), so an operator can find that
 * user's lines -- `journalctl -u mldsa-authd | grep -F "$(authd_admin
 * pseudonym ...)"` -- without the journal holding the identifier itself.
 *
 * Offline, like audit-verify, and for the same reason: the pseudonym key is
 * derived from the key file's root key (key_log = HKDF(root key, store_id,
 * "mldsa-authd/v1/log-pseudonym")), so computing one takes the passphrase,
 * which is exactly who should be able to reverse a pseudonymous journal by
 * guessing. The key stays inside the store; this prints only the result. */
static int cmd_pseudonym(int argc, char **argv, const char *prog)
{
    const char *db = NULL, *ek = NULL, *pass_path = NULL, *server_id = NULL, *who = NULL;
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--store") == 0 && has)            { db = argv[++i]; }
        else if (strcmp(argv[i], "--key") == 0 && has)         { ek = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { pass_path = argv[++i]; }
        else if (strcmp(argv[i], "--server-id") == 0 && has)   { server_id = argv[++i]; }
        else if (strcmp(argv[i], "--id") == 0 && has)          { who = argv[++i]; }
        else { return unexpected(prog, "pseudonym", argv[i]); }
    }
    const uint8_t *id = NULL;
    size_t id_len = 0;
    if (db == NULL || ek == NULL || pass_path == NULL || server_id == NULL || who == NULL ||
        who[0] == '\0' || demo_parse_id(server_id, &id, &id_len) != 0) {
        return need(prog, "pseudonym",
                    "--store store.sqlite3 --key server.ek --passphrase-file PATH "
                    "--server-id ID --id USER-OR-HANDLE");
    }
    /* F539: an identifier the daemon could never hold got a well-formed idh=
     * that is in no journal, and exit 0. The daemon's bound, named. */
    if (!cli_id_in_bounds(who)) {
        fprintf(stderr, "%s pseudonym: --id is 1 to %u bytes of printable ASCII\n", prog,
                (unsigned)AUTHD_CLI_ID_MAX);
        return EX_USAGE;
    }

    uint8_t *pass = NULL;
    size_t pass_len = 0;
    int rc = read_pass(prog, "pseudonym", pass_path, &pass, &pass_len);
    if (rc != EX_OK) {
        return rc;
    }
    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    uint8_t *kek = secure_mem_alloc(STORE_KEK_BYTES);
    if (kek == NULL) {
        authd_secret_free(pass, pass_len);
        return failed(prog, "pseudonym", ek, "allocation-failed");
    }
    errno = 0;
    const keyfile_status_t ks = keyfile_open(ek, id, id_len, (const char *)pass, pass_len, &kp, kek);
    g_key_errno = errno;
    authd_secret_free(pass, pass_len);
    if (ks != KEYFILE_OK) {
        secure_mem_free(kek, STORE_KEK_BYTES);
        return key_failed(prog, "pseudonym", ek, ks);
    }
    mldsa_keypair_free(&kp);          /* the root key is all this needs */

    store_t *store = NULL;
    const store_status_t so = store_open_existing(db, kek, &store);
    secure_mem_free(kek, STORE_KEK_BYTES);
    if (so != STORE_OK) {
        const int rf = failed(prog, "pseudonym", db, store_status_name(so));
        store_say_shape(prog, so);
        return rf;
    }
    /* F231: the pseudonym is keyed from this key AND this store. Under a key
     * the store was not written with, what would be printed is a well-formed
     * idh= that is on no line of any journal, and "no lines" reads as "no
     * activity". The audit chain's last entry says whether the two belong
     * together (F229's check). An empty chain cannot say, and passes. */
    {
        const store_status_t ts = store_audit_tail_check(store);
        if (ts != STORE_OK) {
            store_close(store);
            if (ts == STORE_ERR_CORRUPT) {
                fprintf(stderr, "%s pseudonym: failed: %s: %s: the last audit entry was not written "
                                "under this server key, so a pseudonym made with it is in no journal\n",
                        prog, db, store_status_name(ts));
                return EX_FAIL;
            }
            return failed(prog, "pseudonym", db, store_status_name(ts));
        }
    }
    uint8_t p[STORE_PSEUDONYM_BYTES];
    const store_status_t ps = store_log_pseudonym(store, (const uint8_t *)who, strlen(who), p);
    store_close(store);
    if (ps != STORE_OK) {
        return failed(prog, "pseudonym", db, store_status_name(ps));
    }
    char hex[2u * STORE_PSEUDONYM_BYTES + 1u];
    sodium_bin2hex(hex, sizeof hex, p, sizeof p);
    printf("idh=%s\n", hex);
    sodium_memzero(p, sizeof p);
    return EX_OK;
}

/* ---- authd_admin: --check-config ---------------------------------------- */

/* Delegates to the SAME authd_config_load() and authd_config_check_paths()
 * the daemon calls. Not a second validator: two validators drift, and the one
 * an operator runs would then approve a config the one that matters rejects. */
int authd_cli_config_warnings_as(const authd_config_t *cfg, const char *prog, uid_t me)
{
    int said = 0;
    /* F420. Not a refusal: a single-user development setup is this shape. */
    uid_t shared = 0;
    if (authd_config_shared_uid(cfg, &shared)) {
        fprintf(stderr,
                "%s: warning: uid %lu is in both site_uids and proxy_uids: "
                "the site can state any client address to the rate limiter. "
                "Give the site and the proxy a user each (F420).\n",
                prog, (unsigned long)shared);
        said++;
    }
    /* F338: the limiter's table is sized from these settings, to a ceiling;
     * say so when the ceiling is what will refuse. */
    if (cfg->proxy_protocol_v2) {
        const uint64_t held = ratelimit_entries_wanted(cfg->rate_per_min, cfg->rate_burst, cfg->rate_global_per_sec,
                                                       cfg->max_slots);
        if (held > (uint64_t)RATELIMIT_ENTRIES_MAX) {
            fprintf(stderr,
                    "%s: warning: rate_global_per_sec = %u, rate_per_min = %u, rate_burst = %u and "
                    "max_slots = %u can hold %llu addresses at once and the limiter's table holds %u: "
                    "past that, new addresses are refused limiter-table-full. Raise rate_per_min, or "
                    "lower rate_global_per_sec or rate_burst (F338).\n",
                    prog, cfg->rate_global_per_sec, cfg->rate_per_min, cfg->rate_burst, cfg->max_slots,
                    (unsigned long long)held, (unsigned)RATELIMIT_ENTRIES_MAX);
            said++;
        }
        /* AUTHD-F2: IPv6 /48 aggregate table has a fixed ceiling of RATELIMIT_P48_ENTRIES. */
        {
            const uint32_t base_pm = (cfg->rate_per_min < 1u) ? 1u : cfg->rate_per_min;
            const uint32_t base_bu = (cfg->rate_burst < 1u) ? 1u : cfg->rate_burst;
            uint64_t p48_pm = (uint64_t)base_pm * (uint64_t)RATELIMIT_P48_MULT;
            uint64_t p48_bu = (uint64_t)base_bu * (uint64_t)RATELIMIT_P48_MULT;
            if (p48_pm > (uint64_t)RATELIMIT_PER_MIN_MAX) {
                p48_pm = (uint64_t)RATELIMIT_PER_MIN_MAX;
            }
            if (p48_bu > (uint64_t)RATELIMIT_BURST_MAX) {
                p48_bu = (uint64_t)RATELIMIT_BURST_MAX;
            }
            const uint64_t held48 = ratelimit_entries_wanted((uint32_t)p48_pm, (uint32_t)p48_bu,
                                                           cfg->rate_global_per_sec, cfg->max_slots);
            if (held48 > (uint64_t)RATELIMIT_P48_ENTRIES) {
                fprintf(stderr,
                        "%s: warning: IPv6 /48 aggregate demand can reach %llu entries and the /48 table "
                        "holds %u: past that, new IPv6 /48 prefixes are refused limiter-table-full (503). "
                        "Raise rate_per_min, or lower rate_global_per_sec, rate_burst, or max_slots (F910).\n",
                        prog, (unsigned long long)held48, (unsigned)RATELIMIT_P48_ENTRIES);
                said++;
            }
        }
        /* B-01 / F910: silent upgrades admitted at rate_global_per_sec (plus its
         * initial 1-second burst) can fill max_slots before the global bucket binds. */
        const uint64_t peak_slots =
            (uint64_t)cfg->rate_global_per_sec +
            ((uint64_t)cfg->rate_global_per_sec * (uint64_t)cfg->handshake_timeout_ms + 999u) / 1000u;
        if (peak_slots > (uint64_t)cfg->max_slots) {
            fprintf(stderr,
                    "%s: warning: rate_global_per_sec = %u (with 1 s initial burst) over handshake_timeout_ms = %u "
                    "can admit %llu concurrent connections, which exceeds max_slots = %u: silent upgrades from "
                    "many addresses can fill the pool before the global limit binds (F910).\n",
                    prog, cfg->rate_global_per_sec, cfg->handshake_timeout_ms,
                    (unsigned long long)peak_slots, cfg->max_slots);
            said++;
        }
    }
    /* V4-380, F896: who can use admin.sock. The daemon makes it mode 0600,
     * its own; the kernel then lets in root and the daemon's own user, and
     * of those the daemon closes on any uid that is not in admin_uids. So a
     * uid in the list that is neither 0 nor the daemon's can never connect,
     * and a list without 0 refuses root -- `admin_uids = 1001`, an
     * administrator's own account, leaves nobody able to disable a user,
     * revoke an operator's device or take a backup, and it was "valid".
     * Said, not refused: the logins themselves are unaffected. Which uid is
     * the daemon's is known only when this runs as it (the unit's
     * ExecStartPre does), so run by root this can only count. */
    {
        int lists_root = 0;
        size_t others = 0;
        for (size_t i = 0; i < cfg->n_admin_uids; i++) {
            if (cfg->admin_uids[i] == 0) {
                lists_root = 1;
            } else {
                others++;
            }
        }
        if (cfg->admin_socket[0] != '\0' && cfg->n_admin_uids > 0u) {
            if (!lists_root) {
                fprintf(stderr,
                        "%s: warning: admin_uids does not list 0: root is refused at the administrative "
                        "socket. The socket is made mode 0600 and owned by the daemon's user, so the only "
                        "other uid that can reach it is the daemon's own. List 0 to run authd_admin as "
                        "root (F896).\n", prog);
                said++;
            }
            if (me != 0) {
                for (size_t i = 0; i < cfg->n_admin_uids; i++) {
                    if (cfg->admin_uids[i] != 0 && cfg->admin_uids[i] != me) {
                        fprintf(stderr,
                                "%s: warning: uid %lu is in admin_uids and cannot use the administrative "
                                "socket: it is made mode 0600 and owned by the daemon's user (uid %lu here), "
                                "and only that user and root can connect to it (F896).\n",
                                prog, (unsigned long)cfg->admin_uids[i], (unsigned long)me);
                        said++;
                    }
                }
            } else if (others > 1u) {
                fprintf(stderr,
                        "%s: warning: admin_uids lists %zu uids other than 0 and cannot serve more than one "
                        "of them: the administrative socket is made mode 0600 and owned by the daemon's "
                        "user, and only that user and root can connect to it (F896).\n", prog, others);
                said++;
            }
        }
    }
    /* V4-380, F899: the file that names the store, the key, the passphrase
     * file and the three uid lists. Whoever can write it decides the next
     * start. The passphrase file's owner and mode are checked and refused;
     * this one's were not looked at. Said, not refused: spec 16 gives the
     * shape (0600, the service's user) and a deployment that grew another
     * still starts. */
    if (cfg->file_seen) {
        if ((cfg->file_mode & 022u) != 0u) {
            fprintf(stderr,
                    "%s: warning: the configuration file is mode %04o: writable by its group or by "
                    "everyone. Whoever can write it chooses the store, the key and who may use the "
                    "sockets at the next start. Make it 0600 (F899).\n", prog, (unsigned)cfg->file_mode);
            said++;
        }
        /* Whose it is, asked only as the service's user. Run by root -- the
         * runbook's upgrade does (`sudo authd_admin --check-config`) -- the
         * file is the service user's, which is the shape spec 16 gives, and
         * root cannot tell that user from any other: as first written this
         * warned of every deployment made by the book. */
        if (me != 0 && cfg->file_uid != 0 && cfg->file_uid != me) {
            fprintf(stderr,
                    "%s: warning: the configuration file belongs to uid %lu, which is neither root nor "
                    "the user this runs as (%lu): that user can rewrite it (F899).\n",
                    prog, (unsigned long)cfg->file_uid, (unsigned long)me);
            said++;
        }
    }
    return said;
}

int authd_cli_config_warnings(const authd_config_t *cfg, const char *prog)
{
    return authd_cli_config_warnings_as(cfg, prog, geteuid());
}

static int cmd_check_config(int argc, char **argv, const char *prog)
{
    const char *path = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else {
            return unexpected(prog, "--check-config", argv[i]);
        }
    }
    if (path == NULL) {
        return need(prog, "--check-config", "--config PATH");
    }
    authd_config_t cfg;
    size_t err_line = 0;
    const authd_config_status_t cs = authd_config_load(path, &cfg, &err_line);
    const int cfg_errno = errno;
    if (cs != AUTHD_CFG_OK) {
        fprintf(stderr, "%s: %s: %s", prog, path, authd_config_status_name(cs));
        if (cs == AUTHD_CFG_ERR_IO) {
            fprintf(stderr, " (%s)", authd_config_io_cause(cfg_errno));
        }
        if (authd_config_error_detail()[0] != '\0') {
            fprintf(stderr, ": %s", authd_config_error_detail());   /* F236 */
        }
        if (err_line > 0u) {
            fprintf(stderr, " at line %zu", err_line);
        }
        fprintf(stderr, "\n");
        return EX_CONFIG;
    }
    char detail[AUTHD_CONFIG_DETAIL_MAX];
    const authd_config_status_t ps = authd_config_check_paths(&cfg, detail, sizeof detail);
    if (ps != AUTHD_CFG_OK) {
        fprintf(stderr, "%s: %s: %s\n", prog, path, detail);
        return EX_CONFIG;
    }
    if (authd_config_check_store(&cfg, detail, sizeof detail) != AUTHD_CFG_OK) {
        fprintf(stderr, "%s: %s: %s\n", prog, path, detail);
        return EX_CONFIG;
    }
    (void)authd_cli_config_warnings(&cfg, prog);   /* F545 */
    printf("%s: %s is valid (max_slots=%u handshake_timeout_ms=%u idle_timeout_ms=%u "
           "pad_bucket=%u log_identities=%s log_client_ip=%s)\n", prog, path, cfg.max_slots,
           cfg.handshake_timeout_ms, cfg.idle_timeout_ms, cfg.pad_bucket,
           authd_log_ids_name(cfg.log_identities), authd_log_ip_name(cfg.log_client_ip));
    return EX_OK;
}

void authd_cli_say_valid(const authd_config_t *cfg, const char *cfg_path)
{
    printf("mldsa-authd: %s is valid (max_slots=%u handshake_timeout_ms=%u "
           "idle_timeout_ms=%u pad_bucket=%u proxy_protocol=%s rate_per_min=%u "
           "rate_burst=%u rate_global_per_sec=%u max_conns_per_addr=%u "
           "rate_table=%zu log_identities=%s log_client_ip=%s)\n",
           cfg_path, cfg->max_slots, cfg->handshake_timeout_ms,
           cfg->idle_timeout_ms, cfg->pad_bucket,
           cfg->proxy_protocol_v2 ? "v2" : "none", cfg->rate_per_min,
           cfg->rate_burst, cfg->rate_global_per_sec, cfg->max_conns_per_addr,
           cfg->proxy_protocol_v2
               ? ratelimit_entries_for(cfg->rate_per_min, cfg->rate_burst, cfg->rate_global_per_sec, cfg->max_slots)
               : (size_t)0u,
           authd_log_ids_name(cfg->log_identities), authd_log_ip_name(cfg->log_client_ip));
}

/* ---- authd_admin dispatch ------------------------------------------------ */

static void admin_usage(const char *prog)
{
    fprintf(stderr,
            "usage:\n"
            "  %s init            --dir DIR --server-id ID --passphrase-file PATH\n"
            "  %s keygen-server   --key PATH --pub PATH --server-id ID --passphrase-file PATH\n"
            "  %s migrate-key     --id ID --in OLD.sk --out NEW.ek --passphrase-file PATH\n"
            "  %s rewrap          --id ID --in OLD.ek --out NEW.ek\n"
            "                     --old-passphrase-file A --new-passphrase-file B\n"
            "  %s enroll-operator --socket S --user ID --handle H --pub H.pub [--label TEXT]\n"
            "                     [--expect-fp HEX]\n"
            "  %s enroll-device   --socket S --user ID --handle H --pub H.pub [--label TEXT]\n"
            "                     [--expect-fp HEX] [--create]\n"
            "                     (a device for a user-role account; refused for a user with\n"
            "                      no device at all unless --create)\n"
            "  %s disable-user    --socket S --user ID --reason TEXT\n"
            "  %s enable-user     --socket S --user ID\n"
            "  %s revoke-device   --socket S --handle H --reason TEXT\n"
            "  %s recovery-issue  --socket S --user ID --count N   (1..16; the codes are\n"
            "                     printed once, and replace the ones the user had)\n"
            "  %s list-users      --socket S [--after ID] [--all]\n"
            "  %s list-devices    --socket S --user ID [--active] [--after H] [--all]\n"
            "  %s audit-tail      --socket S [--n N] [--after SEQ] [--all]  (n: 1..24)\n"
            "  %s backup          --socket S --path /absolute/destination\n"
            "  %s audit-verify    --store DB --key server.ek --passphrase-file PATH\n"
            "                     --server-id ID              (offline; no daemon needed)\n"
            "  %s pseudonym       --store DB --key server.ek --passphrase-file PATH\n"
            "                     --server-id ID --id USER-OR-HANDLE   (offline)\n"
            "  %s --check-config  --config PATH\n"
            "\n"
            "Every subcommand above --check-config except init, keygen-server, migrate-key,\n"
            "rewrap, audit-verify and pseudonym talks to a running daemon; those six work on\n"
            "files. audit-verify re-computes the whole audit MAC chain and prints its head, so\n"
            "it runs against a backup as readily as against the live store. pseudonym prints\n"
            "the idh= a daemon with log_identities = hashed logs for that identifier.\n"
            "Passphrases are FILES (mode 0600, owned by you). There is no prompt and no\n"
            "environment variable: argv and the environment are readable by other processes.\n"
            "Exit: 0 ok, 1 operation failed, 2 usage, 3 configuration.\n",
            prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
            prog);
}

/* V4-397 (F872): valueless flags that take no argument in admin_dispatch. */
static int flag_is_valueless(const char *sub, const char *flag)
{
    if (strcmp(sub, "enroll-device") == 0) { return strcmp(flag, "--create") == 0; }
    if (strcmp(sub, "list-users") == 0)    { return strcmp(flag, "--all") == 0; }
    if (strcmp(sub, "list-devices") == 0)  { return strcmp(flag, "--all") == 0 || strcmp(flag, "--active") == 0; }
    if (strcmp(sub, "audit-tail") == 0)    { return strcmp(flag, "--all") == 0; }
    return 0;
}

/* Parse `more=0|1` from the first line of a paged list reply.
 * Returns 1 if more=1, 0 if more=0, -1 if absent/malformed. */
static int reply_more_flag(const char *resp)
{
    const char *nl = strchr(resp, '\n');
    if (nl == NULL) { return -1; }
    const char *p = strstr(resp, " more=");
    if (p == NULL || p >= nl) { return -1; }
    p += 6;
    if (p + 1 == nl && (*p == '0' || *p == '1')) {
        return (*p == '1') ? 1 : 0;
    }
    return -1;
}

/* Extract the value of `key` (following `line_prefix`) from the LAST matching
 * item line in `resp`, up to the next space or newline. Returns 0 on success. */
static int reply_last_cursor(const char *resp, const char *line_prefix, size_t prefix_len,
                             char *out, size_t out_cap)
{
    const char *last = NULL;
    for (const char *p = resp; *p != '\0'; ) {
        if (strncmp(p, line_prefix, prefix_len) == 0) {
            last = p + prefix_len;
        }
        const char *nl = strchr(p, '\n');
        if (nl == NULL) { break; }
        p = nl + 1;
    }
    if (last == NULL) { return -1; }
    size_t n = 0;
    while (last[n] != '\0' && last[n] != ' ' && last[n] != '\n') {
        if (n + 1u >= out_cap) { return -1; }
        out[n] = last[n];
        n++;
    }
    if (n == 0u) { return -1; }
    out[n] = '\0';
    return 0;
}

/* Strict non-negative decimal integer without leading zeros on multi-digit
 * values (F395: "0" ok, "01" rejected). */
static int cli_parse_seq(const char *s, uint64_t *out)
{
    if (s == NULL || s[0] == '\0') { return -1; }
    if (s[0] == '0' && s[1] != '\0') { return -1; }
    return demo_parse_u64(s, 0u, (uint64_t)INT64_MAX, out);
}

/* Runs one or more keyset-paginated list commands, printing each page reply
 * verbatim to stdout. `mode`: 0=LIST-USERS, 1=LIST-DEVICES, 2=AUDIT-TAIL. */
static int cmd_list_paged(const char *prog, const char *sub, const char *sock,
                          int mode, const char *user, int active,
                          uint64_t n_val, const char *after_init, int walk_all)
{
    const char *cmd = (mode == 0) ? "LIST-USERS"
                    : (mode == 1) ? "LIST-DEVICES"
                                  : "AUDIT-TAIL";
    const char *line_prefix = (mode == 0) ? "USER user="
                            : (mode == 1) ? "DEVICE handle="
                                          : "AUDIT seq=";
    const size_t prefix_len = strlen(line_prefix);

    char user_hex[2u * AUTHD_CLI_ID_MAX + 1u];
    user_hex[0] = '\0';
    if (mode == 1) {
        if (cli_id_in_bounds(user) == 0) {
            fprintf(stderr, "%s %s: --user is 1 to %u bytes of printable ASCII\n",
                    prog, sub, (unsigned)AUTHD_CLI_ID_MAX);
            return EX_USAGE;
        }
        hexify(user_hex, user, strlen(user));
    }

    char cursor[2u * AUTHD_CLI_ID_MAX + 1u];
    cursor[0] = '\0';
    uint64_t seq_cursor = 0;
    if (mode == 2) {
        if (after_init != NULL) {
            if (cli_parse_seq(after_init, &seq_cursor) != 0) {
                fprintf(stderr, "%s %s: --after must be a non-negative integer (no leading zeros)\n",
                        prog, sub);
                return EX_USAGE;
            }
        }
        (void)snprintf(cursor, sizeof cursor, "%llu", (unsigned long long)seq_cursor);
    } else if (after_init != NULL && after_init[0] != '\0') {
        if (!cli_id_in_bounds(after_init)) {
            fprintf(stderr, "%s %s: --after is 1 to %u bytes of printable ASCII\n",
                    prog, sub, (unsigned)AUTHD_CLI_ID_MAX);
            return EX_USAGE;
        }
        hexify(cursor, after_init, strlen(after_init));
    }

    static char resp[LOCALCLI_RESP_MAX + 1u];
    for (;;) {
        char args[AUTHD_LINE_MAX];
        int an;
        if (mode == 0) {
            an = snprintf(args, sizeof args, "after=%s", cursor);
        } else if (mode == 1) {
            an = snprintf(args, sizeof args, "user=%s%s after=%s",
                          user_hex, active ? " active=1" : "", cursor);
        } else {
            an = snprintf(args, sizeof args, "n=%llu after=%s",
                          (unsigned long long)n_val, cursor);
        }
        if (an < 0 || (size_t)an >= sizeof args) {
            fprintf(stderr, "%s %s: arguments too long\n", prog, sub);
            return EX_USAGE;
        }
        size_t len = 0;
        const localcli_status_t st = localcli_call(sock, cmd, args, authd_cli_timeout_ms(cmd),
                                                   resp, sizeof resp, &len);
        if (st != LOCALCLI_OK) {
            if (st == LOCALCLI_ERR_CONNECT) {
                fprintf(stderr, "%s %s: %s: %s [fault=%s]\n", prog, sub, sock,
                        localcli_status_name(st), CLI_FAULT_CANNOT_CONNECT);
            } else {
                fprintf(stderr, "%s %s: %s: %s\n", prog, sub, sock, localcli_status_name(st));
            }
            return EX_FAIL;
        }
        char code[64];
        if (localcli_error_code(resp, code, sizeof code)) {
            fprintf(stderr, "%s %s: refused: %s\n", prog, sub, code);
            return EX_FAIL;
        }
        if (localcli_reply_ok(resp) == 0) {
            fprintf(stderr, "%s %s: the reply is not one this protocol has (neither OK nor ERR code=); "
                            "check that --socket names mldsa-authd's admin socket\n", prog, sub);
            return EX_FAIL;
        }
        (void)fwrite(resp, 1u, len, stdout);
        if (!walk_all) {
            return EX_OK;
        }
        const int more = reply_more_flag(resp);
        if (more < 0) {
            fprintf(stderr, "%s %s: paged reply missing valid more=0|1\n", prog, sub);
            return EX_FAIL;
        }
        if (more == 0) {
            return EX_OK;
        }
        char next[2u * AUTHD_CLI_ID_MAX + 1u];
        if (reply_last_cursor(resp, line_prefix, prefix_len, next, sizeof next) != 0) {
            fprintf(stderr, "%s %s: paged reply with more=1 missing cursor\n", prog, sub);
            return EX_FAIL;
        }
        if (mode == 2) {
            uint64_t next_seq = 0;
            if (cli_parse_seq(next, &next_seq) != 0 || next_seq <= seq_cursor) {
                fprintf(stderr, "%s %s: paged cursor did not advance\n", prog, sub);
                return EX_FAIL;
            }
            seq_cursor = next_seq;
        } else {
            uint8_t cur_bin[AUTHD_CLI_ID_MAX], next_bin[AUTHD_CLI_ID_MAX];
            size_t cur_len = 0, next_len = 0;
            const size_t cur_hex_len = strlen(cursor);
            const size_t next_hex_len = strlen(next);
            if (next_hex_len == 0u || (next_hex_len % 2u) != 0u ||
                sodium_hex2bin(next_bin, sizeof next_bin, next, next_hex_len,
                               NULL, &next_len, NULL) != 0 ||
                (cur_hex_len > 0u &&
                 ((cur_hex_len % 2u) != 0u ||
                  sodium_hex2bin(cur_bin, sizeof cur_bin, cursor, cur_hex_len,
                                 NULL, &cur_len, NULL) != 0))) {
                fprintf(stderr, "%s %s: paged cursor did not advance\n", prog, sub);
                return EX_FAIL;
            }
            if (cur_len > 0u) {
                const size_t mn = (cur_len < next_len) ? cur_len : next_len;
                const int cmp = memcmp(next_bin, cur_bin, mn);
                if (cmp < 0 || (cmp == 0 && next_len <= cur_len)) {
                    fprintf(stderr, "%s %s: paged cursor did not advance\n", prog, sub);
                    return EX_FAIL;
                }
            }
        }
        (void)snprintf(cursor, sizeof cursor, "%s", next);
    }
}

static int admin_dispatch(int argc, char **argv, const char *prog);

int authd_cli_admin(int argc, char **argv)
{
    const char *prog = (argc > 0 && argv[0] != NULL) ? argv[0] : "authd_admin";
    return cli_finish_stdout(prog, admin_dispatch(argc, argv, prog));
}

static int admin_dispatch(int argc, char **argv, const char *prog)
{
    if (argc < 2) {
        admin_usage(prog);
        return EX_USAGE;
    }
    const char *sub = argv[1];

    /* F537: a flag given twice is refused, in every subcommand. Skip
     * valueless flags (enroll-device --create, list-users/list-devices/
     * audit-tail --all, list-devices --active) so they never shift subsequent
     * flags out of phase. */
    {
        for (int i = 2; i < argc; ) {
            const char *flag = argv[i];
            for (int j = 2; j < i; ) {
                if (strcmp(flag, argv[j]) == 0) {
                    fprintf(stderr, "%s %s: %s is given more than once\n", prog, sub, flag);
                    return EX_USAGE;
                }
                j += flag_is_valueless(sub, argv[j]) ? 1 : 2;
            }
            i += flag_is_valueless(sub, flag) ? 1 : 2;
        }
    }

    if (strcmp(sub, "init") == 0)           { return cmd_init(argc, argv, prog); }
    if (strcmp(sub, "keygen-server") == 0)  { return cmd_keygen_server(argc, argv, prog); }
    if (strcmp(sub, "migrate-key") == 0)    { return cmd_migrate_key(argc, argv, prog); }
    if (strcmp(sub, "rewrap") == 0)         { return cmd_rewrap(argc, argv, prog); }
    if (strcmp(sub, "enroll-operator") == 0){ return cmd_enroll_operator(argc, argv, prog); }
    if (strcmp(sub, "enroll-device") == 0)  { return cmd_enroll_device(argc, argv, prog); }
    if (strcmp(sub, "backup") == 0)         { return cmd_backup(argc, argv, prog); }
    if (strcmp(sub, "audit-verify") == 0)   { return cmd_audit_verify(argc, argv, prog); }
    if (strcmp(sub, "pseudonym") == 0)      { return cmd_pseudonym(argc, argv, prog); }
    if (strcmp(sub, "--check-config") == 0) { return cmd_check_config(argc, argv, prog); }

    if (strcmp(sub, "disable-user") == 0) {
        opt_t o[] = { { "--user", "user", 1, 1, NULL }, { "--reason", "reason", 1, 1, NULL } };
        return online(argc, argv, prog, sub, "DISABLE-USER", o, 2,
                      "--socket PATH --user ID --reason TEXT");
    }
    if (strcmp(sub, "enable-user") == 0) {
        opt_t o[] = { { "--user", "user", 1, 1, NULL } };
        return online(argc, argv, prog, sub, "ENABLE-USER", o, 1, "--socket PATH --user ID");
    }
    /* F397: an operator's device is revoked from admin.sock only (V4-82), and
     * no tool could do it: the daemon has had REVOKE-DEVICE on this socket
     * all along, and the one way to send it was a line written by hand. An
     * operator's stolen laptop could be answered with disable-user, which
     * ends every device they have, and enable-user, which re-admits the
     * stolen one. --reason is required, as it is for disable-user. */
    if (strcmp(sub, "revoke-device") == 0) {
        opt_t o[] = { { "--handle", "handle", 1, 1, NULL }, { "--reason", "reason", 1, 1, NULL } };
        return online(argc, argv, prog, sub, "REVOKE-DEVICE", o, 2,
                      "--socket PATH --handle H --reason TEXT");
    }
    /* V4-380, F894: recovery codes for a user, minted by the operator. The
     * daemon has taken RECOVERY-ISSUE on this socket all along (and an
     * OPERATOR's codes on this socket only), and the one way to send it was
     * a line written by hand. It is the way back for somebody whose only
     * device was a browser: revoking the device ended their codes (F164),
     * the site's sign-up says user-exists, and enroll-device wants a .pub
     * file, which no page hands out. With one code they use the site's
     * recovery page, which enrols the browser's new key. --count is
     * required and is the daemon's 1..RECOVERY_CODES_MAX; what is sent is
     * the number that was parsed (F263). The reply is the codes, on standard
     * output, once. */
    if (strcmp(sub, "recovery-issue") == 0) {
        char count_canon[24];
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
                uint64_t v = 0;
                if (demo_parse_u64(argv[i + 1], 1u, RECOVERY_CODES_MAX, &v) != 0) {
                    fprintf(stderr, "%s recovery-issue: --count must be 1..%u\n", prog,
                            (unsigned)RECOVERY_CODES_MAX);
                    return EX_USAGE;
                }
                (void)snprintf(count_canon, sizeof count_canon, "%llu", (unsigned long long)v);
                argv[i + 1] = count_canon;
            }
        }
        opt_t o[] = { { "--user", "user", 1, 1, NULL }, { "--count", "count", 0, 1, NULL } };
        const int rc = online(argc, argv, prog, sub, "RECOVERY-ISSUE", o, 2,
                              "--socket PATH --user ID --count 1..16");
        if (rc == EX_OK) {
            fprintf(stderr, "%s recovery-issue: these are shown once and kept nowhere. Whoever holds one can "
                            "enrol a device as this user, so give them to the user and to nobody else. The "
                            "codes the user had before this no longer work. (Note: the reference site and "
                            "browser pages redeem user-role codes only; operator codes cannot be spent on "
                            "site.sock.)\n", prog);
        }
        return rc;
    }
    if (strcmp(sub, "list-users") == 0) {
        const char *sock = NULL, *after = NULL;
        int walk_all = 0;
        for (int i = 2; i < argc; i++) {
            const int has = (i + 1 < argc);
            if (strcmp(argv[i], "--socket") == 0 && has)     { sock = argv[++i]; }
            else if (strcmp(argv[i], "--after") == 0 && has) { after = argv[++i]; }
            else if (strcmp(argv[i], "--all") == 0)          { walk_all = 1; }
            else { return unexpected(prog, sub, argv[i]); }
        }
        if (sock == NULL) {
            return need(prog, sub, "--socket PATH [--after ID] [--all]");
        }
        if (after == NULL && !walk_all) {
            return online(argc, argv, prog, sub, "LIST-USERS", NULL, 0, "--socket PATH");
        }
        return cmd_list_paged(prog, sub, sock, 0, NULL, 0, 0u, after, walk_all);
    }
    if (strcmp(sub, "list-devices") == 0) {
        const char *sock = NULL, *user = NULL, *after = NULL;
        int active = 0, walk_all = 0;
        for (int i = 2; i < argc; i++) {
            const int has = (i + 1 < argc);
            if (strcmp(argv[i], "--socket") == 0 && has)     { sock = argv[++i]; }
            else if (strcmp(argv[i], "--user") == 0 && has)  { user = argv[++i]; }
            else if (strcmp(argv[i], "--after") == 0 && has) { after = argv[++i]; }
            else if (strcmp(argv[i], "--active") == 0)       { active = 1; }
            else if (strcmp(argv[i], "--all") == 0)          { walk_all = 1; }
            else { return unexpected(prog, sub, argv[i]); }
        }
        if (sock == NULL || user == NULL) {
            return need(prog, sub, "--socket PATH --user ID [--active] [--after H] [--all]");
        }
        if (after == NULL && !active && !walk_all) {
            opt_t o[] = { { "--user", "user", 1, 1, NULL } };
            return online(argc, argv, prog, sub, "LIST-DEVICES", o, 1, "--socket PATH --user ID");
        }
        return cmd_list_paged(prog, sub, sock, 1, user, active, 0u, after, walk_all);
    }
    if (strcmp(sub, "audit-tail") == 0) {
        const char *sock = NULL, *n_str = NULL, *after = NULL;
        int walk_all = 0;
        for (int i = 2; i < argc; i++) {
            const int has = (i + 1 < argc);
            if (strcmp(argv[i], "--socket") == 0 && has)     { sock = argv[++i]; }
            else if (strcmp(argv[i], "--n") == 0 && has)     { n_str = argv[++i]; }
            else if (strcmp(argv[i], "--after") == 0 && has) { after = argv[++i]; }
            else if (strcmp(argv[i], "--all") == 0)          { walk_all = 1; }
            else { return unexpected(prog, sub, argv[i]); }
        }
        if (sock == NULL || (n_str == NULL && !walk_all && after == NULL)) {
            return need(prog, sub, "--socket PATH [--n 1..24] [--after SEQ] [--all]");
        }
        uint64_t n_val = AUTHD_LIST_MAX;
        if (n_str != NULL && demo_parse_u64(n_str, 1u, AUTHD_LIST_MAX, &n_val) != 0) {
            fprintf(stderr, "%s audit-tail: --n must be 1..%u\n", prog,
                    (unsigned)AUTHD_LIST_MAX);
            return EX_USAGE;
        }
        if (after == NULL && !walk_all) {
            char n_canon[24];
            (void)snprintf(n_canon, sizeof n_canon, "%llu", (unsigned long long)n_val);
            for (int i = 2; i < argc; i++) {
                if (strcmp(argv[i], "--n") == 0 && i + 1 < argc) {
                    argv[i + 1] = n_canon;
                }
            }
            opt_t o[] = { { "--n", "n", 0, 1, NULL } };
            return online(argc, argv, prog, sub, "AUDIT-TAIL", o, 1, "--socket PATH --n 1..24");
        }
        return cmd_list_paged(prog, sub, sock, 2, NULL, 0, n_val, after, walk_all);
    }

    fprintf(stderr, "%s: unknown subcommand '%s'\n", prog, sub);
    admin_usage(prog);
    return EX_USAGE;
}

/* authd_client -- the device's tool -- is client_cli.c since V4-13a, built on
 * client_core.c. */
