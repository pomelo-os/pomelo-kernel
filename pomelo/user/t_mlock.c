/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 The Pomelo OS authors
 */
/* Memory locking and populating (docs/perf-notes.md F): mlock / mlock2 / munlock / mlockall / munlockall with VmLck in
 * /proc/self/status and RLIMIT_MEMLOCK, MAP_LOCKED, MAP_POPULATE, madvise(MADV_WILLNEED / MADV_POPULATE_READ / _WRITE) and the
 * errors of each.  Passes on Linux 6.8 as well (the page-fault counts are bounds, not exact values). */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>

#ifndef SYS_mlock2
#define SYS_mlock2 325
#endif
#ifndef MADV_POPULATE_READ
#define MADV_POPULATE_READ 22
#define MADV_POPULATE_WRITE 23
#endif
#ifndef MAP_POPULATE
#define MAP_POPULATE 0x8000
#endif

#define PG 4096UL
#define MIB (1024UL * 1024)

static long status_kb(const char *name)
{
    char buf[8192];
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    char key[32];
    snprintf(key, sizeof key, "\n%s:", name);
    char *p = strstr(buf, key);
    return p ? atol(p + strlen(key)) : -1;
}

static long minflt(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_minflt;
}

static char *anon(size_t len, int extra)
{
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | extra, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

static void test_basic(void)
{
    long base = status_kb("VmLck");
    CHECK(base == 0);
    char *p = anon(MIB, 0);
    REQUIRE(p);
    CHECK(mlock(p, MIB) == 0);
    CHECK(status_kb("VmLck") == 1024);
    CHECK(munlock(p, MIB) == 0);
    CHECK(status_kb("VmLck") == 0);
    CHECK(munlock(p, MIB) == 0);                 /* not locked: fine */
    CHECK(mlock(p, 0) == 0);                     /* empty range */
    /* the start is rounded down, the end up */
    CHECK(mlock(p + PG + 100, 1) == 0);
    CHECK(status_kb("VmLck") == 4);
    CHECK(mlock(p + PG - 1, 2) == 0);            /* touches pages 0 and 1; page 1 is locked already */
    CHECK(status_kb("VmLck") == 8);
    /* overlap counted once */
    CHECK(mlock(p, 3 * PG) == 0);
    CHECK(status_kb("VmLck") == 12);
    /* DONTNEED on locked pages is refused, like Linux */
    CHECK(madvise(p, PG, MADV_DONTNEED) == -1 && errno == EINVAL);
    CHECK(munlock(p, 3 * PG) == 0);
    CHECK(madvise(p, PG, MADV_DONTNEED) == 0);
    /* a locked range that is partly unmapped */
    CHECK(mlock(p, 4 * PG) == 0);
    CHECK(munmap(p + PG, PG) == 0);
    CHECK(status_kb("VmLck") == 12);
    CHECK(munmap(p, MIB) == 0);
    CHECK(status_kb("VmLck") == 0);
}

static void test_errors(void)
{
    char *p = anon(4 * PG, 0);
    REQUIRE(p);
    CHECK(munmap(p + PG, PG) == 0);              /* hole in the middle */
    errno = 0;
    CHECK(mlock(p, 4 * PG) == -1 && errno == ENOMEM);
    errno = 0;
    CHECK(munlock(p, 4 * PG) == -1 && errno == ENOMEM);
    errno = 0;
    CHECK(mlock((void *)0x10000000000UL, PG) == -1 && errno == ENOMEM);   /* nothing mapped there */
    CHECK(status_kb("VmLck") == 0);                                      /* the failed call locked nothing (Linux locks the mapped part) */
    munlock(p, PG);
    errno = 0;
    CHECK(mlockall(0) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(mlockall(MCL_ONFAULT) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(mlockall(8) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(syscall(SYS_mlock2, p, PG, 2) == -1 && errno == EINVAL);
    munmap(p, 4 * PG);
}

static void test_mlock2_onfault(void)
{
    char *a = anon(MIB, 0), *b = anon(MIB, 0);
    REQUIRE(a && b);
    long r0 = status_kb("VmRSS");
    CHECK(syscall(SYS_mlock2, a, MIB, 1) == 0);          /* MLOCK_ONFAULT: locked, not populated */
    long r1 = status_kb("VmRSS");
    CHECK(status_kb("VmLck") == 1024);
    CHECK(r1 - r0 < 64);
    CHECK(syscall(SYS_mlock2, b, MIB, 0) == 0);          /* populated now */
    long r2 = status_kb("VmRSS");
    CHECK(r2 - r1 >= 1024);
    munlock(a, MIB);
    munlock(b, MIB);
    munmap(a, MIB);
    munmap(b, MIB);
}

static void test_all(void)
{
    char *p = anon(2 * MIB, 0);
    REQUIRE(p);
    CHECK(mlockall(MCL_CURRENT) == 0);
    CHECK(status_kb("VmLck") >= 2048);
    pid_t c = fork();
    if (c == 0) {                                        /* locks are not inherited */
        _exit(status_kb("VmLck") == 0 ? 0 : 1);
    }
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(munlockall() == 0);
    CHECK(status_kb("VmLck") == 0);
    CHECK(mlockall(MCL_FUTURE) == 0);
    CHECK(status_kb("VmLck") == 0);                      /* only future mappings */
    char *q = anon(MIB, 0);
    CHECK(q != NULL);
    CHECK(status_kb("VmLck") >= 1024);
    CHECK(munlockall() == 0);
    CHECK(status_kb("VmLck") == 0);
    char *r = anon(MIB, 0);                              /* no longer locked */
    CHECK(r && status_kb("VmLck") == 0);
    /* MAP_LOCKED */
    char *l = anon(MIB, MAP_LOCKED);
    CHECK(l && status_kb("VmLck") == 1024);
    munmap(l, MIB);
    CHECK(status_kb("VmLck") == 0);
    munmap(p, 2 * MIB);
    if (q) munmap(q, MIB);
    if (r) munmap(r, MIB);
}

static void test_limit(void)
{
    pid_t c = fork();
    if (c == 0) {
        struct rlimit rl;
        CHILD_CHECK(getrlimit(RLIMIT_MEMLOCK, &rl) == 0 && rl.rlim_cur > 0, 10);
        rl.rlim_cur = 64 * 1024;
        rl.rlim_max = 64 * 1024;
        CHILD_CHECK(setrlimit(RLIMIT_MEMLOCK, &rl) == 0, 11);
        if (geteuid() == 0) {
            CHILD_CHECK(setgid(1000) == 0 && setuid(1000) == 0, 12);   /* root may lock without limit: become an ordinary user */
        }
        char *p = anon(MIB, 0);
        CHILD_CHECK(p, 13);
        errno = 0;
        CHILD_CHECK(mlock(p, 128 * 1024) == -1 && errno == ENOMEM, 14);
        CHILD_CHECK(status_kb("VmLck") == 0, 15);
        CHILD_CHECK(mlock(p, 32 * 1024) == 0, 16);
        CHILD_CHECK(mlock(p, 64 * 1024) == 0, 17);             /* the first 32 KiB are locked already */
        errno = 0;
        CHILD_CHECK(mlock(p + 64 * 1024, PG) == -1 && errno == ENOMEM, 18);
        errno = 0;
        char *m = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0);
        CHILD_CHECK(m == MAP_FAILED && errno == EAGAIN, 19);
        errno = 0;
        CHILD_CHECK(mlockall(MCL_CURRENT) == -1 && errno == ENOMEM, 20);
        rl.rlim_cur = rl.rlim_max = 128 * 1024;
        errno = 0;
        CHILD_CHECK(setrlimit(RLIMIT_MEMLOCK, &rl) == -1 && errno == EPERM, 21);   /* may not raise the hard limit */
        rl.rlim_cur = rl.rlim_max = 0;
        CHILD_CHECK(setrlimit(RLIMIT_MEMLOCK, &rl) == 0, 22);
        errno = 0;
        CHILD_CHECK(mlock(p + 128 * 1024, PG) == -1 && errno == EPERM, 23);
        CHILD_CHECK(munlock(p, MIB) == 0, 24);
        _exit(0);
    }
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st));
    if (WIFEXITED(st) && WEXITSTATUS(st)) printf("t_mlock: limit child failed at step %d\n", WEXITSTATUS(st));
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void test_populate(void)
{
    long r0 = status_kb("VmRSS");
    char *a = anon(2 * MIB, MAP_POPULATE);
    REQUIRE(a);
    CHECK(status_kb("VmRSS") - r0 >= 2048);
    long f0 = minflt();
    for (size_t i = 0; i < 2 * MIB; i += PG) a[i] = 1;
    CHECK(minflt() - f0 <= 4);
    munmap(a, 2 * MIB);

    char path[] = "/tmp/t_mlockXXXXXX";
    int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    unlink(path);
    char *buf = malloc(MIB);
    REQUIRE(buf);
    for (size_t i = 0; i < MIB; i++) buf[i] = (char)(i * 7);
    for (int k = 0; k < 2; k++) CHECK(write(fd, buf, MIB) == (ssize_t)MIB);
    /* without populate every page is a fault (or fault-around group) */
    volatile char *p = mmap(NULL, 2 * MIB, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(p != (void *)MAP_FAILED);
    long n0 = minflt();
    long sum = 0;
    for (size_t i = 0; i < 2 * MIB; i += PG) sum += p[i];
    long plain = minflt() - n0;
    munmap((void *)p, 2 * MIB);
    /* with MAP_POPULATE there are none */
    p = mmap(NULL, 2 * MIB, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
    REQUIRE(p != (void *)MAP_FAILED);
    n0 = minflt();
    for (size_t i = 0; i < 2 * MIB; i += PG) sum += p[i];
    long populated = minflt() - n0;
    CHECK(populated <= 2);
    CHECK(plain > populated);
    CHECK(p[5] == (char)(5 * 7) && p[MIB + 5] == (char)(5 * 7));
    munmap((void *)p, 2 * MIB);
    (void)sum;

    /* a mapping longer than the file: populating stops at the end, no signal */
    p = mmap(NULL, 8 * PG, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
    CHECK(p != (void *)MAP_FAILED);
    if (p != (void *)MAP_FAILED) munmap((void *)p, 8 * PG);

    /* madvise */
    p = mmap(NULL, 2 * MIB, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(p != (void *)MAP_FAILED);
    errno = 0;
    CHECK(madvise((void *)(p + 1), PG, MADV_WILLNEED) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(madvise((void *)p, PG, 1000) == -1 && errno == EINVAL);
    errno = 0;
    char *hole = anon(2 * PG, 0);            /* a page that is certainly unmapped */
    REQUIRE(hole);
    munmap(hole + PG, PG);
    CHECK(madvise(hole + PG, PG, MADV_WILLNEED) == -1 && errno == ENOMEM);
    CHECK(madvise(hole, 2 * PG, MADV_WILLNEED) == -1 && errno == ENOMEM);      /* the range must be mapped completely */
    munmap(hole, PG);
    CHECK(madvise((void *)p, 0, MADV_WILLNEED) == 0);
    CHECK(madvise((void *)p, 2 * MIB, MADV_WILLNEED) == 0);
    for (size_t i = 0; i < 2 * MIB; i += PG) sum += p[i];
    CHECK(p[PG + 9] == (char)((PG + 9) * 7));
    munmap((void *)p, 2 * MIB);

    p = mmap(NULL, 2 * MIB, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(p != (void *)MAP_FAILED);
    int rc = madvise((void *)p, 2 * MIB, MADV_POPULATE_READ);
    if (rc == 0) {
        n0 = minflt();
        for (size_t i = 0; i < 2 * MIB; i += PG) sum += p[i];
        CHECK(minflt() - n0 <= 2);
    } else {
        CHECK(errno == EINVAL);                 /* a kernel before 5.14 */
    }
    munmap((void *)p, 2 * MIB);

    char *w = mmap(NULL, 2 * MIB, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    REQUIRE(w != MAP_FAILED);
    rc = madvise(w, 2 * MIB, MADV_POPULATE_WRITE);
    if (rc == 0) {
        n0 = minflt();
        for (size_t i = 0; i < 2 * MIB; i += PG) w[i] = 3;      /* private copies exist: no faults */
        CHECK(minflt() - n0 <= 2);
        CHECK(w[PG] == 3);
    }
    errno = 0;
    char *h2 = anon(2 * PG, 0);
    REQUIRE(h2);
    munmap(h2 + PG, PG);
    CHECK(madvise(h2, 2 * PG, MADV_POPULATE_READ) == -1 && errno == ENOMEM);
    munmap(h2, PG);
    munmap(w, 2 * MIB);
    /* the file itself is unchanged by private writes */
    char chk[16];
    CHECK(pread(fd, chk, 1, PG + 9) == 1 && chk[0] == (char)((PG + 9) * 7));
    close(fd);
    free(buf);
}

int main(void)
{
    TEST_INIT("t_mlock");
    test_basic();
    test_errors();
    test_mlock2_onfault();
    test_all();
    test_limit();
    test_populate();
    TEST_DONE();
}
