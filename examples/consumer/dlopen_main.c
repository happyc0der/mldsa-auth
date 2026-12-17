/* Loads the shared object the way an interpreter loads an extension module,
 * and calls into it. Usage: consumer_dlopen <path to the shared object> */
#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <shared object>\n", argv[0]);
        return 2;
    }
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) {
        fprintf(stderr, "consumer: FAILED: dlopen: %s\n", dlerror());
        return 1;
    }
    int (*selftest)(void) = (int (*)(void))dlsym(h, "consumer_shared_selftest");
    if (selftest == NULL) {
        fprintf(stderr, "consumer: FAILED: dlsym: %s\n", dlerror());
        return 1;
    }
    const int rc = selftest();
    if (rc != 0) {
        fprintf(stderr, "consumer: FAILED: the self-test inside the shared object returned %d\n", rc);
        return 1;
    }
    dlclose(h);
    printf("CONSUMER-OK shared: sign, verify and a key encapsulation inside a loaded shared object\n");
    return 0;
}
