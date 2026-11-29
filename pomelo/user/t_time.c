/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Clocks, sleeping, and preemption between CPU-bound processes. */
#define _GNU_SOURCE
#include "test.h"
#include <sched.h>
#include <time.h>
#include <sys/time.h>

static long long now_ns(clockid_t id)
{
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0)
        return -1;
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

#define MS 1000000LL
#define UPPER (5000 * MS)       /* generous: the kernel runs under a slow emulator */

static void test_sleep(void)
{
    struct timespec req = { 0, 50 * MS }, rem = { 9, 9 };
    long long t0 = now_ns(CLOCK_MONOTONIC);
    int r;
    while ((r = nanosleep(&req, &req)) == -1 && errno == EINTR)
        ;
    long long dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(r == 0);
    CHECK(dt >= 50 * MS);
    CHECK(dt < UPPER);
    if (dt < 50 * MS || dt >= UPPER)
        printf("t_time: nanosleep(50 ms) took %lld us\n", dt / 1000);

    /* Zero-length sleep returns at once; invalid nanoseconds are rejected. */
    req = (struct timespec){ 0, 0 };
    CHECK(nanosleep(&req, &rem) == 0);
    req = (struct timespec){ 0, 1000000000L };
    errno = 0;
    CHECK(nanosleep(&req, NULL) == -1 && errno == EINVAL);

    /* Relative clock_nanosleep on CLOCK_MONOTONIC. */
    req = (struct timespec){ 0, 30 * MS };
    t0 = now_ns(CLOCK_MONOTONIC);
    while ((r = clock_nanosleep(CLOCK_MONOTONIC, 0, &req, &req)) == EINTR)
        ;
    dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(r == 0);
    CHECK(dt >= 30 * MS && dt < UPPER);

    /* Several short sleeps add up. */
    t0 = now_ns(CLOCK_MONOTONIC);
    for (int i = 0; i < 5; i++)
        sleep_ms(10);
    dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(dt >= 50 * MS && dt < UPPER);
}

static void test_clocks(void)
{
    struct timespec ts;
    struct timeval tv;

    long long prev = now_ns(CLOCK_MONOTONIC);
    REQUIRE(prev >= 0);
    int backwards = 0, bad_nsec = 0;
    for (int i = 0; i < 20000; i++) {
        CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
        if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L)
            bad_nsec++;
        long long t = (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
        if (t < prev)
            backwards++;
        prev = t;
    }
    CHECK(backwards == 0);
    CHECK(bad_nsec == 0);

    /* The clock advances while we burn CPU without ever entering the kernel to sleep. */
    long long t0 = now_ns(CLOCK_MONOTONIC), t = t0;
    volatile unsigned long spin = 0;
    for (long i = 0; i < 2000000000L && t - t0 < 30 * MS; i++) {
        spin += (unsigned long)i;
        if ((i & 0xfff) == 0)
            t = now_ns(CLOCK_MONOTONIC);
    }
    CHECK(t - t0 >= 30 * MS);

    /* The wall-clock interfaces agree with each other. */
    CHECK(clock_gettime(CLOCK_REALTIME, &ts) == 0);
    CHECK(gettimeofday(&tv, NULL) == 0);
    time_t tt = time(NULL);
    CHECK(tv.tv_usec >= 0 && tv.tv_usec < 1000000);
    CHECK(llabs((long long)tv.tv_sec - (long long)ts.tv_sec) <= 2);
    CHECK(llabs((long long)tt - (long long)ts.tv_sec) <= 2);
    long long r0 = now_ns(CLOCK_REALTIME);
    sleep_ms(20);
    CHECK(now_ns(CLOCK_REALTIME) - r0 >= 20 * MS);

    errno = 0;
    CHECK(clock_gettime((clockid_t)12345, &ts) == -1 && errno == EINVAL);
    CHECK(sched_yield() == 0);
}

/* Two CPU hogs started together. Each reports to a shared pipe every 20 ms of its
 * own wall time for 300 ms. With preemptive scheduling the reports interleave;
 * with run-to-completion they would come out as AAAA...BBBB. */
static void hog(int id, int start_fd, int out_fd)
{
    char c;
    while (read(start_fd, &c, 1) == -1 && errno == EINTR)
        ;
    long long t0 = now_ns(CLOCK_MONOTONIC), next = 20 * MS;
    volatile unsigned long work = 0;
    for (;;) {
        for (int i = 0; i < 2000; i++)
            work += (unsigned long)i;
        long long dt = now_ns(CLOCK_MONOTONIC) - t0;
        if (dt >= next) {
            c = (char)('A' + id);
            if (write(out_fd, &c, 1) != 1)
                _exit(10);
            next += 20 * MS;
        }
        if (dt >= 300 * MS)
            break;
    }
    _exit(0);
}

static void test_preemption(void)
{
    int start[2], out[2];
    pid_t pid[2];
    char log[256];
    REQUIRE(pipe(start) == 0 && pipe(out) == 0);
    for (int i = 0; i < 2; i++) {
        pid[i] = fork();
        REQUIRE(pid[i] >= 0);
        if (pid[i] == 0) {
            close(start[1]);
            close(out[0]);
            hog(i, start[0], out[1]);
        }
    }
    close(start[0]);
    close(out[1]);
    long long t0 = now_ns(CLOCK_MONOTONIC);
    CHECK(write(start[1], "gg", 2) == 2);
    ssize_t n = read_all(out[0], log, sizeof log - 1);     /* until both have exited */
    long long dt = now_ns(CLOCK_MONOTONIC) - t0;
    log[n < 0 ? 0 : n] = 0;
    CHECK_CHILD_EXIT(pid[0], 0);
    CHECK_CHILD_EXIT(pid[1], 0);
    close(start[1]);
    close(out[0]);

    int count[2] = { 0, 0 }, switches = 0;
    for (ssize_t i = 0; i < n; i++) {
        if (log[i] == 'A' || log[i] == 'B')
            count[log[i] - 'A']++;
        if (i > 0 && log[i] != log[i - 1])
            switches++;
    }
    CHECK(count[0] >= 5 && count[1] >= 5);      /* both made progress */
    CHECK(switches >= 2);                       /* ...and took turns doing so */
    CHECK(dt >= 300 * MS && dt < 2 * UPPER);
    if (t_failures)
        printf("t_time: hog log \"%s\" (%lld ms)\n", log, dt / MS);

    /* A sleeper is woken on time even while a sibling hogs the CPU. */
    pid_t busy = fork();
    REQUIRE(busy >= 0);
    if (busy == 0)
        for (;;)
            ;
    t0 = now_ns(CLOCK_MONOTONIC);
    sleep_ms(50);
    dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(dt >= 50 * MS && dt < UPPER);
    CHECK(waitpid(busy, NULL, WNOHANG) == 0);
    CHECK(kill(busy, SIGKILL) == 0);
    CHECK(killed_by(wait_for(busy), SIGKILL));
}

int main(void)
{
    TEST_INIT("t_time");
    test_sleep();
    test_clocks();
    test_preemption();
    TEST_DONE();
}
