/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Run-time loading: dlopen / dlsym / dlclose through the dynamic linker. */
#define _GNU_SOURCE
#include "test.h"
#include <dlfcn.h>
#include <math.h>

int main(void)
{
    TEST_INIT("t_dl");

    void *h = dlopen("libm.so.6", RTLD_NOW);
    if (!h)
        printf("t_dl: dlopen(libm.so.6): %s\n", dlerror());
    REQUIRE(h != NULL);

    double (*my_cos)(double) = (double (*)(double))dlsym(h, "cos");
    double (*my_pow)(double, double) = (double (*)(double, double))dlsym(h, "pow");
    REQUIRE(my_cos != NULL && my_pow != NULL);
    volatile double zero = 0.0, pi = 3.14159265358979323846, two = 2.0, ten = 10.0;
    CHECK(my_cos(zero) == 1.0);
    CHECK(my_cos(pi) < -0.999999999 && my_cos(pi) >= -1.0);
    CHECK(my_cos(pi / 3) > 0.4999999 && my_cos(pi / 3) < 0.5000001);
    CHECK(my_pow(two, ten) == 1024.0);

    /* Unknown symbol: NULL plus an error message. */
    dlerror();
    CHECK(dlsym(h, "pomelo_no_such_symbol") == NULL);
    CHECK(dlerror() != NULL);

    /* Opening it again gives the same handle (reference counted). */
    void *h2 = dlopen("libm.so.6", RTLD_LAZY);
    CHECK(h2 == h);
    CHECK(dlclose(h2) == 0);
    CHECK(my_cos(zero) == 1.0);                 /* still loaded: one reference left */
    CHECK(dlclose(h) == 0);

    /* Load, use and unload repeatedly: the mappings come and go cleanly. */
    for (int i = 0; i < 5; i++) {
        void *again = dlopen("libm.so.6", RTLD_NOW | RTLD_LOCAL);
        CHECK(again != NULL);
        if (!again)
            break;
        double (*my_sqrt)(double) = (double (*)(double))dlsym(again, "sqrt");
        volatile double x = 144.0;
        CHECK(my_sqrt != NULL && my_sqrt(x) == 12.0);
        CHECK(dlclose(again) == 0);
    }

    /* A library that does not exist fails cleanly. */
    dlerror();
    CHECK(dlopen("libpomelo-does-not-exist.so.1", RTLD_NOW) == NULL);
    const char *err = dlerror();
    CHECK(err != NULL && strstr(err, "libpomelo-does-not-exist.so.1") != NULL);
    CHECK(dlopen("/nonexistent/dir/libx.so", RTLD_NOW) == NULL);
    /* A file that is not an ELF object is rejected, not mapped. */
    CHECK(dlopen("/etc/passwd", RTLD_NOW) == NULL);
    CHECK(dlerror() != NULL);

    /* The main program and the already-loaded libc are reachable too. */
    void *self = dlopen(NULL, RTLD_NOW);
    CHECK(self != NULL);
    CHECK(dlsym(RTLD_DEFAULT, "printf") != NULL);
    if (self) {
        CHECK(dlsym(self, "malloc") != NULL);
        CHECK(dlclose(self) == 0);
    }
    Dl_info info;
    CHECK(dladdr((void *)dlsym(RTLD_DEFAULT, "strlen"), &info) != 0 && info.dli_fname != NULL &&
          strstr(info.dli_fname, "libc.so") != NULL);
    TEST_DONE();
}
