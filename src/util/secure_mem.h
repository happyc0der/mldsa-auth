#ifndef MLDSA_AUTH_UTIL_SECURE_MEM_H
#define MLDSA_AUTH_UTIL_SECURE_MEM_H

#include <stddef.h>
#include <stdint.h>

/* V4-379: these are C functions. Without this a C++ program that includes
 * the header compiles and then fails at the link, looking for names C++
 * has decorated. */
#ifdef __cplusplus
extern "C" {
#endif

/*
 * Thin wrappers over libsodium's secure allocator (sodium_malloc /
 * sodium_free / sodium_memzero) for private keys, shared secrets, and
 * session keys (Security Requirement 4.2). Every buffer obtained from
 * secure_mem_alloc() must be released via secure_mem_free() on every exit
 * path, including error returns -- there is no implicit cleanup.
 */

/* Allocates `len` bytes of secret-material storage via sodium_malloc.
 * Returns NULL on failure (len == 0, or the underlying allocation
 * failed). The returned memory's contents are unspecified -- callers
 * that need it zeroed must do so themselves.
 *
 * Initialises libsodium if the program has not (V4-379): sodium_init() is
 * called here, and a failure of it is a NULL. A program that replaces
 * libsodium's random generator (randombytes_set_implementation) must
 * still do so, and call sodium_init() itself, before anything in this
 * library is used. */
void *secure_mem_alloc(size_t len);

/* Wipes `len` bytes at `ptr`. No-op if ptr is NULL. Safe to call on any
 * memory holding secret material, not just secure_mem_alloc'd buffers --
 * e.g. stack-allocated scratch buffers that briefly held key material. */
void secure_mem_wipe(void *ptr, size_t len);

/* Wipes and frees memory obtained from secure_mem_alloc(). No-op if ptr
 * is NULL. `len` is accepted for API symmetry with secure_mem_alloc /
 * secure_mem_wipe, but sodium_free() tracks and zeroes the allocation's
 * actual size internally regardless. */
void secure_mem_free(void *ptr, size_t len);

/* Returns the host memory page size in bytes (V4-401, F893). Implemented in
 * src/util/secure_mem_info.c so test allocators that replace secure_mem.c
 * (tests/counting_secure_mem.c) do not collide with these helpers. */
size_t secure_mem_page_bytes(void);

/* Checks whether RLIMIT_MEMLOCK is sufficient for `need_bytes` (V4-401, F893).
 * Writes the current soft limit to *limit_out when non-NULL (UINT64_MAX for
 * RLIM_INFINITY, 0 on error/unsupported). Returns 1 if sufficient (or
 * unlimited), 0 if insufficient, -1 on error or unsupported platform. */
int secure_mem_mlock_check(size_t need_bytes, uint64_t *limit_out);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MLDSA_AUTH_UTIL_SECURE_MEM_H */
