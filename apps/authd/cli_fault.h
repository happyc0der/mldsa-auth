#ifndef MLDSA_AUTH_APPS_AUTHD_CLI_FAULT_H
#define MLDSA_AUTH_APPS_AUTHD_CLI_FAULT_H

/* Canonical [fault=...] tokens shared across mldsa-authd, authd_admin, and
 * authd_client (V4-401, F451). Intentionally stdio-free so authd_main.c may
 * include it above its #pragma GCC poison block without tripping
 * tools/audit/check_daemon_stderr.sh. */

#include <errno.h>

#include "authd_secret.h"
#include "keyfile.h"

#define CLI_FAULT_MISSING_FILE       "missing-file"
#define CLI_FAULT_NOT_OWNED          "not-owned"
#define CLI_FAULT_UNSAFE_PERMISSIONS "unsafe-permissions"
#define CLI_FAULT_CANNOT_CONNECT     "cannot-connect"
#define CLI_FAULT_CLOSED_BEFORE_SH   "closed-before-server-hello"
#define CLI_FAULT_DECRYPTION_FAILED  "decryption-failed"
#define CLI_FAULT_BAD_FORMAT         "bad-format"
#define CLI_FAULT_ID_MISMATCH        "id-mismatch"

static inline const char *cli_fault_for_secret(authd_secret_status_t st, int err)
{
    switch (st) {
    case AUTHD_SECRET_ERR_OPEN:
        return (err == ENOENT) ? CLI_FAULT_MISSING_FILE : NULL;
    case AUTHD_SECRET_ERR_OWNER:
        return CLI_FAULT_NOT_OWNED;
    case AUTHD_SECRET_ERR_PERMISSIONS:
        return CLI_FAULT_UNSAFE_PERMISSIONS;
    default:
        return NULL;
    }
}

static inline const char *cli_fault_for_keyfile(keyfile_status_t st, int err)
{
    switch (st) {
    case KEYFILE_ERR_IO:
        return (err == ENOENT) ? CLI_FAULT_MISSING_FILE : NULL;
    case KEYFILE_ERR_PERMISSIONS:
        return CLI_FAULT_UNSAFE_PERMISSIONS;
    case KEYFILE_ERR_FORMAT:
    case KEYFILE_ERR_PARAMS:
    case KEYFILE_ERR_IMAGE:
        return CLI_FAULT_BAD_FORMAT;
    case KEYFILE_ERR_DECRYPT:
        return CLI_FAULT_DECRYPTION_FAILED;
    case KEYFILE_ERR_ID_MISMATCH:
        return CLI_FAULT_ID_MISMATCH;
    default:
        return NULL;
    }
}

#endif /* MLDSA_AUTH_APPS_AUTHD_CLI_FAULT_H */
