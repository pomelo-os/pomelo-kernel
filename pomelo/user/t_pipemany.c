/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Many pipes / eventfds / epoll instances: running into the descriptor limit must give EMFILE (never ENOMEM),
 * pipe buffers must be allocated on demand (more buffered data than the boot-time kernel heap can hold must work),
 * and everything must be given back on close. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/sysinfo.h>

#define MAXFD 4096
static int fds[MAXFD];

static long free_kb(void)
{
    struct sysinfo si;
    if (sysinfo(&si) != 0)
        return -1;
    return (long)((unsigned long long)si.freeram * si.mem_unit / 1024);
}

static void close_all(int n)
{
    for (int i = 0; i < n; i++)
        close(fds[i]);
}

/* Create pipes until the table is full; every pipe gets `fill` bytes. Returns the descriptors used. */
static int fill_pipes(size_t fill, int *last_errno, long *buffered)
{
    static char chunk[65536];
    int n = 0;
    memset(chunk, 'x', sizeof chunk);
    *buffered = 0;
    for (;;) {
        int p[2];
        if (pipe(p) != 0) {
            *last_errno = errno;
            break;
        }
        fds[n++] = p[0];
        fds[n++] = p[1];
        if (fill) {
            fcntl(p[1], F_SETFL, O_NONBLOCK);
            ssize_t w = write(p[1], chunk, fill);
            if (w > 0)
                *buffered += w;
            else
                CHECK(w > 0);
        }
        if (n + 2 > MAXFD)
            break;
    }
    return n;
}

int main(void)
{
    TEST_INIT("t_pipemany");
    long before = free_kb();
    long after1 = 0, after_last = 0;

    /* 1. Idle pipes up to the limit: EMFILE, and no memory kept after close. */
    for (int round = 0; round < 3; round++) {
        int e = 0;
        long buffered;
        int n = fill_pipes(0, &e, &buffered);
        CHECK(n > 100);
        CHECK(e == EMFILE);
        close_all(n);
    }

    /* 2. Full pipes (64 KiB each): far more data than the boot-time kernel heap (a few MiB) can hold. */
    for (int round = 0; round < 4; round++) {
        int e = 0;
        long buffered;
        int n = fill_pipes(65536, &e, &buffered);
        CHECK(n > 100);
        CHECK(e == EMFILE);
        CHECK(buffered == (long)(n / 2) * 65536);
        /* read one back from the middle: still intact */
        char b[16];
        int mid = (n / 4) * 2;
        CHECK(read(fds[mid], b, sizeof b) == (ssize_t)sizeof b && b[0] == 'x');
        close_all(n);
        if (round == 1)
            after1 = free_kb();
        after_last = free_kb();
    }
    /* Memory used by round 3 and round 4 must be the same as after round 2 (give or take a little noise). */
    CHECK(after1 > 0 && after_last > after1 - 2048);
    /* (the kernel heap keeps the memory it grew to for its own reuse, so 'before' is only informational) */
    printf("t_pipemany: free %ld kB before, %ld after round 2, %ld at the end\n", before, after1, after_last);

    /* 3. Mixed: eventfds and epoll instances until the table is full. */
    for (int round = 0; round < 2; round++) {
        int n = 0, e = 0;
        for (;;) {
            int fd = (n % 2) ? eventfd(0, 0) : epoll_create1(0);
            if (fd < 0) {
                e = errno;
                break;
            }
            fds[n++] = fd;
        }
        CHECK(n > 100);
        CHECK(e == EMFILE);
        close_all(n);
    }

    /* 4. A few descriptors are usable again right after everything was closed. */
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(write(p[1], "hi", 2) == 2);
    char b[4];
    CHECK(read(p[0], b, 4) == 2);
    close(p[0]);
    close(p[1]);
    TEST_DONE();
}
