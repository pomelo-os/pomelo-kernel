/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* eventfd, timerfd and signalfd, each on its own (t_epoll combines them). */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int ready(int fd, short events)
{
    struct pollfd p = { fd, events, 0 };
    int r = poll(&p, 1, 0);
    return r == 1 ? p.revents : 0;
}

/* Blocking 8-byte read that survives EINTR. */
static int read_u64(int fd, uint64_t *v)
{
    ssize_t n;
    while ((n = read(fd, v, sizeof *v)) == -1 && errno == EINTR)
        ;
    return n == (ssize_t)sizeof *v ? 0 : -1;
}

static void test_eventfd(void)
{
    uint64_t v = 0;
    char small[4];

    int fd = eventfd(5, EFD_NONBLOCK | EFD_CLOEXEC);
    REQUIRE(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC && (fcntl(fd, F_GETFL) & O_NONBLOCK));
    CHECK(ready(fd, POLLIN | POLLOUT) == (POLLIN | POLLOUT));
    CHECK(read(fd, &v, sizeof v) == 8 && v == 5);       /* read returns and clears the counter */
    errno = 0;
    CHECK(read(fd, &v, sizeof v) == -1 && errno == EAGAIN);
    CHECK(ready(fd, POLLIN | POLLOUT) == POLLOUT);
    v = 3;
    CHECK(write(fd, &v, sizeof v) == 8);
    v = 4;
    CHECK(write(fd, &v, sizeof v) == 8);
    CHECK(read(fd, &v, sizeof v) == 8 && v == 7);       /* writes add up */
    v = 0;
    CHECK(write(fd, &v, sizeof v) == 8);                /* adding zero is allowed, wakes nobody */
    CHECK(ready(fd, POLLIN) == 0);

    errno = 0;
    CHECK(read(fd, small, sizeof small) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(write(fd, small, sizeof small) == -1 && errno == EINVAL);
    v = UINT64_MAX;
    errno = 0;
    CHECK(write(fd, &v, sizeof v) == -1 && errno == EINVAL);
    /* The counter tops out at 2^64 - 2: one more would block. */
    v = UINT64_MAX - 1;
    CHECK(write(fd, &v, sizeof v) == 8);
    CHECK(ready(fd, POLLIN | POLLOUT) == POLLIN);       /* full: readable, not writable */
    v = 1;
    errno = 0;
    CHECK(write(fd, &v, sizeof v) == -1 && errno == EAGAIN);
    CHECK(read(fd, &v, sizeof v) == 8 && v == UINT64_MAX - 1);
    close(fd);

    /* Semaphore mode: each read takes exactly one. */
    fd = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK);
    REQUIRE(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == 0);
    v = 3;
    CHECK(write(fd, &v, sizeof v) == 8);
    for (int i = 0; i < 3; i++)
        CHECK(read(fd, &v, sizeof v) == 8 && v == 1);
    errno = 0;
    CHECK(read(fd, &v, sizeof v) == -1 && errno == EAGAIN);
    close(fd);
    errno = 0;
    CHECK(eventfd(0, 0x40000000) == -1 && errno == EINVAL);

    /* Across fork: a blocked reader is woken by the other process, both ways. */
    int to_child = eventfd(0, 0), to_parent = eventfd(0, 0);
    REQUIRE(to_child >= 0 && to_parent >= 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        uint64_t c = 0;
        CHILD_CHECK(read_u64(to_child, &c) == 0 && c == 42, 10);    /* blocks until the parent writes */
        for (int i = 0; i < 3; i++) {
            c = 100;
            CHILD_CHECK(write(to_parent, &c, sizeof c) == 8, 11);
        }
        _exit(0);
    }
    sleep_ms(30);
    long long t0 = now_ms();
    v = 42;
    CHECK(write(to_child, &v, sizeof v) == 8);
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(now_ms() - t0 < 5000);
    CHECK(read_u64(to_parent, &v) == 0 && v == 300);
    close(to_child);
    close(to_parent);
}

static struct itimerspec its(long value_ms, long interval_ms)
{
    struct itimerspec t;
    t.it_value.tv_sec = value_ms / 1000;
    t.it_value.tv_nsec = value_ms % 1000 * 1000000L;
    t.it_interval.tv_sec = interval_ms / 1000;
    t.it_interval.tv_nsec = interval_ms % 1000 * 1000000L;
    return t;
}

static long to_ms(struct timespec ts)
{
    return (long)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static void test_timerfd(void)
{
    uint64_t n = 0;
    struct itimerspec t, cur, old;

    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    REQUIRE(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(timerfd_gettime(fd, &cur) == 0 && to_ms(cur.it_value) == 0 && to_ms(cur.it_interval) == 0);
    CHECK(ready(fd, POLLIN) == 0);                      /* disarmed: never readable */

    /* One-shot, relative: read() blocks until it fires. */
    t = its(50, 0);
    long long t0 = now_ms();
    CHECK(timerfd_settime(fd, 0, &t, NULL) == 0);
    CHECK(timerfd_gettime(fd, &cur) == 0 && to_ms(cur.it_value) > 0 && to_ms(cur.it_value) <= 50);
    CHECK(read_u64(fd, &n) == 0 && n == 1);
    long long dt = now_ms() - t0;
    CHECK(dt >= 40 && dt < 5000);
    if (dt < 40 || dt >= 5000)
        printf("t_eventfd: 50 ms one-shot timerfd fired after %lld ms\n", dt);
    CHECK(timerfd_gettime(fd, &cur) == 0 && to_ms(cur.it_value) == 0);  /* one-shot: now disarmed */

    /* Interval: the read returns how many periods went by since the last read. */
    CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    errno = 0;
    CHECK(read(fd, &n, sizeof n) == -1 && errno == EAGAIN);
    t = its(20, 20);
    t0 = now_ms();
    CHECK(timerfd_settime(fd, 0, &t, &old) == 0);
    CHECK(to_ms(old.it_value) == 0);
    sleep_ms(110);
    CHECK(ready(fd, POLLIN) == POLLIN);
    long long before = now_ms() - t0;
    CHECK(read(fd, &n, sizeof n) == 8);
    long long after = now_ms() - t0;
    /* ~5 expected; bounds follow the time that really passed, with 10 ms tick slack. */
    CHECK((long long)n >= before / 20 - 2 && (long long)n <= after / 20 + 1 && n >= 2);
    if (!((long long)n >= before / 20 - 2 && (long long)n <= after / 20 + 1))
        printf("t_eventfd: 20 ms interval timer: %llu expirations in %lld..%lld ms\n",
               (unsigned long long)n, before, after);
    CHECK(timerfd_gettime(fd, &cur) == 0 && to_ms(cur.it_interval) == 20 && to_ms(cur.it_value) <= 20);
    /* It keeps going: wait for a few more with poll(). */
    uint64_t total = 0;
    t0 = now_ms();
    while (total < 3 && now_ms() - t0 < 5000) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 1000) == 1 && read(fd, &n, sizeof n) == 8)
            total += n;
    }
    CHECK(total >= 3);
    dt = now_ms() - t0;
    CHECK(dt >= 30 && dt < 5000);

    /* Disarm: it_value of zero. The old setting is handed back. */
    t = its(0, 0);
    CHECK(timerfd_settime(fd, 0, &t, &old) == 0 && to_ms(old.it_interval) == 20);
    (void)!read(fd, &n, sizeof n);                      /* drop anything that fired meanwhile */
    sleep_ms(50);
    errno = 0;
    CHECK(read(fd, &n, sizeof n) == -1 && errno == EAGAIN);

    /* Absolute deadline. */
    struct timespec nowts;
    clock_gettime(CLOCK_MONOTONIC, &nowts);
    memset(&t, 0, sizeof t);
    t.it_value = nowts;
    t.it_value.tv_nsec += 40 * 1000000L;
    if (t.it_value.tv_nsec >= 1000000000L)
        t.it_value.tv_sec++, t.it_value.tv_nsec -= 1000000000L;
    CHECK(fcntl(fd, F_SETFL, 0) == 0);
    t0 = now_ms();
    CHECK(timerfd_settime(fd, TFD_TIMER_ABSTIME, &t, NULL) == 0);
    CHECK(read_u64(fd, &n) == 0 && n == 1);
    dt = now_ms() - t0;
    CHECK(dt >= 30 && dt < 5000);
    /* A deadline in the past fires immediately. */
    t.it_value = nowts;
    CHECK(timerfd_settime(fd, TFD_TIMER_ABSTIME, &t, NULL) == 0);
    CHECK(read_u64(fd, &n) == 0 && n == 1);
    /* Re-arming replaces the pending setting instead of adding to it. */
    t = its(10000, 0);
    CHECK(timerfd_settime(fd, 0, &t, NULL) == 0);
    t = its(20, 0);
    CHECK(timerfd_settime(fd, 0, &t, NULL) == 0);
    t0 = now_ms();
    CHECK(read_u64(fd, &n) == 0 && n == 1 && now_ms() - t0 < 5000);
    close(fd);

    /* The other clocks. */
    static const clockid_t clocks[] = { CLOCK_REALTIME, CLOCK_BOOTTIME };
    for (int i = 0; i < 2; i++) {
        fd = timerfd_create(clocks[i], TFD_NONBLOCK);
        CHECK(fd >= 0);
        if (fd < 0)
            continue;
        CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
        t = its(20, 0);
        CHECK(timerfd_settime(fd, 0, &t, NULL) == 0);
        struct pollfd p = { fd, POLLIN, 0 };
        CHECK(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN));
        CHECK(read(fd, &n, sizeof n) == 8 && n == 1);
        close(fd);
    }
    errno = 0;
    CHECK(timerfd_create(12345, 0) == -1 && errno == EINVAL);

    /* The expiration count is shared with a child that inherited the fd. */
    fd = timerfd_create(CLOCK_MONOTONIC, 0);
    REQUIRE(fd >= 0);
    t = its(30, 0);
    CHECK(timerfd_settime(fd, 0, &t, NULL) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        uint64_t c = 0;
        _exit(read_u64(fd, &c) == 0 && c == 1 ? 0 : 20);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(ready(fd, POLLIN) == 0);                      /* the child consumed it */
    close(fd);
}

static volatile sig_atomic_t handler_calls;

static void count_signal(int sig)
{
    (void)sig;
    handler_calls++;
}

static void test_signalfd(void)
{
    sigset_t mask, old, two;
    struct signalfd_siginfo si[4];
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = count_signal;
    sigemptyset(&sa.sa_mask);
    REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0 && sigaction(SIGUSR2, &sa, NULL) == 0);
    handler_calls = 0;

    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    sigemptyset(&two);
    sigaddset(&two, SIGUSR1);
    sigaddset(&two, SIGUSR2);
    sigaddset(&two, SIGCHLD);
    REQUIRE(sigprocmask(SIG_BLOCK, &two, &old) == 0);

    int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    REQUIRE(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    errno = 0;
    CHECK(read(fd, si, sizeof si[0]) == -1 && errno == EAGAIN);
    CHECK(ready(fd, POLLIN) == 0);

    CHECK(raise(SIGUSR1) == 0);
    CHECK(ready(fd, POLLIN) == POLLIN);
    memset(si, 0, sizeof si);
    CHECK(read(fd, si, sizeof si) == (ssize_t)sizeof si[0]);        /* exactly one record */
    CHECK(si[0].ssi_signo == SIGUSR1);
    errno = 0;
    CHECK(read(fd, si, sizeof si[0]) == -1 && errno == EAGAIN);     /* consumed: no longer pending */
    errno = 0;
    CHECK(read(fd, si, 8) == -1 && errno == EINVAL);                /* buffer too small */

    /* A signal outside the fd's mask is not reported through it. */
    CHECK(raise(SIGUSR2) == 0);
    CHECK(ready(fd, POLLIN) == 0);
    /* Widening the mask of the existing fd picks it up, together with a new one. */
    CHECK(signalfd(fd, &two, 0) == fd);
    CHECK(raise(SIGUSR1) == 0);
    int seen1 = 0, seen2 = 0, records = 0;
    for (int tries = 0; tries < 4 && records < 2; tries++) {
        ssize_t n = read(fd, si, sizeof si);
        if (n <= 0)
            break;
        CHECK(n % (ssize_t)sizeof si[0] == 0);
        for (int i = 0; i < (int)(n / (ssize_t)sizeof si[0]); i++, records++) {
            seen1 += si[i].ssi_signo == SIGUSR1;
            seen2 += si[i].ssi_signo == SIGUSR2;
        }
    }
    CHECK(records == 2 && seen1 == 1 && seen2 == 1);

    /* A signal from another process wakes a blocking read / poll. */
    CHECK(fcntl(fd, F_SETFL, 0) == 0);
    pid_t parent = getpid();
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        sleep_ms(30);
        _exit(kill(parent, SIGUSR2) == 0 ? 7 : 8);
    }
    /* Two things become pending: SIGUSR2 from the child and SIGCHLD for its exit. */
    int got_usr2 = 0, got_chld = 0;
    long long t0 = now_ms();
    while ((!got_usr2 || !got_chld) && now_ms() - t0 < 5000) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 1000) != 1)
            continue;
        ssize_t n = read(fd, si, sizeof si[0]);
        if (n != (ssize_t)sizeof si[0])
            break;
        got_usr2 += si[0].ssi_signo == SIGUSR2;
        got_chld += si[0].ssi_signo == SIGCHLD;
    }
    CHECK(got_usr2 == 1 && got_chld == 1);
    CHECK_CHILD_EXIT(pid, 7);

    /* None of this ever ran a handler, and nothing is left pending. */
    close(fd);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    CHECK(handler_calls == 0);
    /* Without the fd the blocked signal is delivered the ordinary way on unblock. */
    CHECK(sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(handler_calls == 0);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    CHECK(handler_calls == 1);
    signal(SIGUSR1, SIG_DFL);
    signal(SIGUSR2, SIG_DFL);
}

int main(void)
{
    TEST_INIT("t_eventfd");
    test_eventfd();
    test_timerfd();
    test_signalfd();
    TEST_DONE();
}
