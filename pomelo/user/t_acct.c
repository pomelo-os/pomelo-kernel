/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Per-process accounting in /proc/PID/stat (utime, stime, minflt) and /proc/pomelo_syscalls (docs/BROWSER-SPEED.md). */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <sys/mman.h>

/* fields 10 (minflt), 14 (utime), 15 (stime) of /proc/self/stat */
static int read_stat(unsigned long long *minflt, unsigned long long *utime, unsigned long long *stime)
{
    char buf[1024];
    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    char *p = strrchr(buf, ')');
    if (!p) return -1;
    unsigned long long v[14];
    int pid_state = 0;
    char st;
    long ppid, pgrp, sid, tty, tpgid, flags;
    int got = sscanf(p + 2, "%c %ld %ld %ld %ld %ld %ld %llu %llu %llu %llu %llu %llu", &st, &ppid, &pgrp, &sid, &tty, &tpgid, &flags,
                     &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]);
    (void)pid_state;
    if (got < 13) return -1;
    *minflt = v[0]; *utime = v[4]; *stime = v[5];
    return 0;
}

static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

int main(void)
{
    TEST_INIT("t_acct");
    unsigned long long f0, u0, s0, f1, u1, s1;
    REQUIRE(read_stat(&f0, &u0, &s0) == 0);

    /* page faults: touch 200 fresh anonymous pages */
    size_t pages = 200;
    volatile char *m = mmap(NULL, pages * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(m != (void *)MAP_FAILED);
    for (size_t i = 0; i < pages; i++) m[i * 4096] = 1;
    REQUIRE(read_stat(&f1, &u1, &s1) == 0);
    CHECK(f1 >= f0 + pages - 10);
    CHECK(f1 <= f0 + pages + 100);

    /* user time: spin for 400 ms of wall clock in user mode: many timer ticks (100 Hz, about 40; a loaded host may coalesce some) must be charged as user time */
    double t0 = now_ms();
    volatile unsigned long x = 0;
    while (now_ms() - t0 < 400) for (int i = 0; i < 10000; i++) x += i;
    unsigned long long f2, u2, s2;
    REQUIRE(read_stat(&f2, &u2, &s2) == 0);
    CHECK(u2 >= u1 + 10);
    CHECK(u2 <= u1 + 60);   /* not more than the wall time (plus the other CPU's tick of the same process, none here) */

    /* a child's time is not ours, and a process that only sleeps is charged (almost) nothing */
    pid_t pid = fork();
    if (pid == 0) { usleep(300000); _exit(0); }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    unsigned long long f3, u3, s3;
    REQUIRE(read_stat(&f3, &u3, &s3) == 0);
    CHECK(u3 <= u2 + 5);

    /* /proc/pomelo_syscalls exists: either the "off" notice or the big-lock summary */
    char buf[256];
    int fd = open("/proc/pomelo_syscalls", O_RDONLY);
    CHECK(fd >= 0);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        CHECK(n > 0);
        if (n > 0) { buf[n] = 0; CHECK(strstr(buf, "diagnostics are off") || strstr(buf, "bkl acquisitions")); }
        close(fd);
    }
    TEST_DONE();
}
