#include "secure_mem.h"

#include <stdint.h>

#if !defined(__EMSCRIPTEN__)
#include <sys/resource.h>
#include <unistd.h>
#endif

size_t secure_mem_page_bytes(void) {
#if !defined(__EMSCRIPTEN__) && defined(_SC_PAGESIZE)
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) {
        return (size_t)ps;
    }
#endif
    return 4096u;
}

int secure_mem_mlock_check(size_t need_bytes, uint64_t *limit_out) {
    if (limit_out != NULL) {
        *limit_out = 0;
    }
#if defined(RLIMIT_MEMLOCK) && !defined(__EMSCRIPTEN__)
    struct rlimit rl;
    if (getrlimit(RLIMIT_MEMLOCK, &rl) != 0) {
        return -1;
    }
    if (rl.rlim_cur == RLIM_INFINITY) {
        if (limit_out != NULL) {
            *limit_out = UINT64_MAX;
        }
        return 1;
    }
    if (limit_out != NULL) {
        *limit_out = (uint64_t)rl.rlim_cur;
    }
    return ((uint64_t)rl.rlim_cur >= (uint64_t)need_bytes) ? 1 : 0;
#else
    (void)need_bytes;
    return -1;
#endif
}
