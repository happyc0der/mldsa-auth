#include "secure_mem.h"

#include <sodium.h>

void *secure_mem_alloc(size_t len) {
    if (len == 0) {
        return NULL;
    }
    /* V4-379: sodium_malloc() is only defined after sodium_init(). Before it
     * the allocator's page size and canary are unset, and the first key
     * generation in a program that had not called sodium_init() itself
     * ended in abort() -- in 57 runs of 64, and in 55 of another 64. Every
     * program in this tree calls it first; a program of someone else's
     * could not be expected to know. sodium_init() is safe to call again
     * and from any thread: 0 the first time, 1 after that, -1 if it cannot
     * be done, and then there is no secret memory to give. */
    if (sodium_init() < 0) {
        return NULL;
    }
    return sodium_malloc(len);
}

void secure_mem_wipe(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    sodium_memzero(ptr, len);
}

void secure_mem_free(void *ptr, size_t len) {
    (void)len; /* sodium_free() knows the allocation's real size and
                * always zeroes it before releasing the memory. */
    if (ptr != NULL) {
        sodium_free(ptr);
    }
}
