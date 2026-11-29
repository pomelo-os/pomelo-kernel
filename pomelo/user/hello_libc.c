/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* An ordinary glibc program, statically linked, built with the host gcc. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

static __thread int tls_value = 42;

int main(int argc, char **argv)
{
    struct utsname u;
    struct timespec ts;
    int on_stack;

    printf("hello from glibc printf: argc=%d argv[0]=%s pid=%d\n", argc, argv[0], (int)getpid());
    if (uname(&u) != 0)
        return 1;
    printf("uname: %s %s %s %s\n", u.sysname, u.release, u.version, u.machine);

    char *small = malloc(100);
    char *big = malloc(8 << 20);            /* served by mmap */
    if (!small || !big)
        return 2;
    strcpy(small, "heap works");
    memset(big, 0x5a, 8 << 20);
    printf("malloc: small=%p (%s) big=%p big[last]=%#x\n", (void *)small, small, (void *)big,
           (unsigned char)big[(8 << 20) - 1]);
    printf("aslr: main=%p stack=%p heap=%p\n", (void *)main, (void *)&on_stack, (void *)small);
    free(big);
    free(small);

    if (tls_value != 42)
        return 3;
    tls_value++;
    printf("tls: %d, floating point: %.3f\n", tls_value, 355.0 / 113.0);

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 4;
    printf("clock: %ld.%09ld s since boot\n", (long)ts.tv_sec, ts.tv_nsec);
    return 0;
}
