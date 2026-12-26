#ifndef MLDSA_AUTH_UTIL_MLDSA_VERSION_H
#define MLDSA_AUTH_UTIL_MLDSA_VERSION_H

#ifdef __cplusplus
extern "C" {
#endif

#define MLDSA_AUTH_VERSION_MAJOR 2
#define MLDSA_AUTH_VERSION_MINOR 1
#define MLDSA_AUTH_VERSION_PATCH 0
#define MLDSA_AUTH_VERSION_NUM   20100
#define MLDSA_AUTH_VERSION_STRING "2.1.0"

/* Returns the library version string (MLDSA_AUTH_VERSION_STRING). */
const char *mldsa_version_string(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MLDSA_AUTH_UTIL_MLDSA_VERSION_H */
