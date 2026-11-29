/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Resource reporting: VmRSS/VmHWM/VmPeak/VmSize/VmData/VmStk/Threads in /proc/self/status, getrusage
 * (RUSAGE_SELF / CHILDREN), wait4's rusage (CPU time, maxrss, page faults, context switches), and the
 * MAP_HUGETLB / huge page lines.  All bounds are generous: the numbers must be plausible and monotonic. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/resource.h>

#define MIB (1024UL * 1024)

/* Value in kB of a "Name:\t  123 kB" line of /proc/self/status, -1 if absent. */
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
    if (!p) return -1;
    return atol(p + strlen(key));
}

static void touch(volatile char *p, size_t len)
{
    for (size_t i = 0; i < len; i += 4096) p[i] = (char)i;
}

static void burn_ms(long ms)
{
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    volatile unsigned long x = 0;
    do {
        for (int i = 0; i < 100000; i++) x += i;
        clock_gettime(CLOCK_MONOTONIC, &b);
    } while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}

static long tv_ms(struct timeval t) { return t.tv_sec * 1000 + t.tv_usec / 1000; }

static void *idle_thread(void *a) { (void)a; sleep(1); return NULL; }

static void test_status(void)
{
    long rss0 = status_kb("VmRSS"), hwm0 = status_kb("VmHWM"), size0 = status_kb("VmSize"), peak0 = status_kb("VmPeak");
    CHECK(rss0 > 0 && hwm0 >= rss0 && size0 > 0 && peak0 >= size0);
    CHECK(status_kb("VmData") >= 0 && status_kb("VmStk") >= 0);
    CHECK(status_kb("Threads") >= 1);

    size_t len = 48 * MIB;
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    long size1 = status_kb("VmSize"), rss1 = status_kb("VmRSS");
    CHECK(size1 >= size0 + 47 * 1024);             /* mapped, not touched */
    CHECK(rss1 < rss0 + 4 * 1024);                 /* ...so (almost) not resident */
    touch(p, len);
    long rss2 = status_kb("VmRSS"), hwm2 = status_kb("VmHWM"), peak2 = status_kb("VmPeak");
    CHECK(rss2 >= rss1 + 46 * 1024);               /* touched: resident */
    CHECK(hwm2 >= rss2 && hwm2 >= rss0 + 46 * 1024);
    CHECK(peak2 >= size1);
    CHECK(status_kb("VmData") >= 47 * 1024);
    munmap(p, len);
    long rss3 = status_kb("VmRSS"), hwm3 = status_kb("VmHWM"), size3 = status_kb("VmSize"), peak3 = status_kb("VmPeak");
    CHECK(rss3 <= rss2 - 46 * 1024);               /* gone again */
    CHECK(hwm3 + 1024 >= hwm2);                    /* the high-water mark stays (Linux: within its per-thread batching) */
    CHECK(size3 <= size1 - 47 * 1024 && peak3 >= peak2);

    /* threads are counted */
    pthread_t th[3];
    for (int i = 0; i < 3; i++) REQUIRE(pthread_create(&th[i], NULL, idle_thread, NULL) == 0);
    CHECK(status_kb("Threads") == 4);
    for (int i = 0; i < 3; i++) pthread_join(th[i], NULL);

    /* statm: second field = resident pages */
    FILE *f = fopen("/proc/self/statm", "r");
    long sz = 0, res = 0;
    CHECK(f && fscanf(f, "%ld %ld", &sz, &res) == 2 && sz > 0 && res > 0);
    if (f) fclose(f);
}

static void test_getrusage(void)
{
    struct rusage a, b;
    CHECK(getrusage(RUSAGE_SELF, &a) == 0);
    size_t len = 32 * MIB;
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    touch(p, len);
    burn_ms(150);
    for (int i = 0; i < 20; i++) usleep(500);
    CHECK(getrusage(RUSAGE_SELF, &b) == 0);
    CHECK(b.ru_maxrss >= a.ru_maxrss && b.ru_maxrss >= 32 * 1024);
    CHECK(b.ru_minflt >= a.ru_minflt + 7000);                 /* 8192 pages touched */
    long cpu_a = tv_ms(a.ru_utime) + tv_ms(a.ru_stime), cpu_b = tv_ms(b.ru_utime) + tv_ms(b.ru_stime);
    CHECK(cpu_b >= cpu_a + 100 && cpu_b <= cpu_a + 3000);     /* about 150 ms of work; sampling is per tick */
    CHECK(b.ru_nvcsw >= a.ru_nvcsw + 10);                     /* the sleeps */
    CHECK(b.ru_majflt >= a.ru_majflt);
    munmap(p, len);
    struct rusage c;
    CHECK(getrusage(RUSAGE_SELF, &c) == 0 && c.ru_maxrss >= b.ru_maxrss);   /* monotonic */
    CHECK(getrusage(RUSAGE_THREAD, &c) == 0);
    CHECK(getrusage(42, &c) == -1 && errno == EINVAL);
}

static void test_children(void)
{
    struct rusage before, after;
    CHECK(getrusage(RUSAGE_CHILDREN, &before) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        size_t len = 24 * MIB;
        char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHILD_CHECK(p != MAP_FAILED, 2);
        touch(p, len);
        burn_ms(200);
        _exit(0);
    }
    int st = 0;
    struct rusage ru;
    memset(&ru, 0xff, sizeof ru);
    pid_t r = wait4(pid, &st, 0, &ru);
    CHECK(r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    long cpu = tv_ms(ru.ru_utime) + tv_ms(ru.ru_stime);
    CHECK(cpu >= 100 && cpu <= 3000);
    CHECK(ru.ru_maxrss >= 24 * 1024 && ru.ru_maxrss <= 400 * 1024);
    CHECK(ru.ru_minflt >= 5000);
    CHECK(getrusage(RUSAGE_CHILDREN, &after) == 0);
    long cpu_after = tv_ms(after.ru_utime) + tv_ms(after.ru_stime), cpu_before = tv_ms(before.ru_utime) + tv_ms(before.ru_stime);
    CHECK(cpu_after >= cpu_before + 100);
    CHECK(after.ru_maxrss >= 24 * 1024);
    CHECK(after.ru_minflt >= before.ru_minflt + 5000);
}

static void test_hugetlb(void)
{
    long total = -1;
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    int have_size = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (!strncmp(line, "HugePages_Total:", 16)) total = atol(line + 16);
        if (!strncmp(line, "Hugepagesize:", 13)) have_size = 1;
    }
    if (f) fclose(f);
    CHECK(total >= 0 && have_size);
    if (total == 0) {   /* nothing reserved: Linux says ENOMEM, and so do we (no pretend huge pages) */
        void *p = mmap(NULL, 2 * MIB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
        CHECK(p == MAP_FAILED && errno == ENOMEM);
        if (p != MAP_FAILED) munmap(p, 2 * MIB);
    }
    /* MADV_HUGEPAGE is a hint: success or EINVAL, never a crash */
    void *q = mmap(NULL, 4 * MIB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(q != MAP_FAILED);
    int rc = madvise(q, 4 * MIB, MADV_HUGEPAGE);
    CHECK(rc == 0 || errno == EINVAL);
    touch(q, 4 * MIB);
    munmap(q, 4 * MIB);
}

int main(void)
{
    TEST_INIT("t_rusage");
    test_status();
    test_getrusage();
    test_children();
    test_hugetlb();
    TEST_DONE();
}
