/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* epoll (level-triggered), plus the select/pselect/ppoll equivalents.
 *
 * Pomelo accepts EPOLLET but treats it as level-triggered, so strict edge
 * semantics are deliberately not tested here; everything below holds for both
 * kernels. */
#define _GNU_SOURCE
#include "test.h"
#include "sock.h"
#include <ctype.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/timerfd.h>

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int add(int ep, int fd, uint32_t events, uint64_t data)
{
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = events;
    ev.data.u64 = data;
    return epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
}

static int mod(int ep, int fd, uint32_t events, uint64_t data)
{
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = events;
    ev.data.u64 = data;
    return epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
}

/* epoll_wait that retries on EINTR. */
static int wait_ev(int ep, struct epoll_event *ev, int max, int timeout_ms)
{
    int n;
    while ((n = epoll_wait(ep, ev, max, timeout_ms)) == -1 && errno == EINTR)
        ;
    return n;
}

static void test_basic(void)
{
    struct epoll_event ev[8];
    int p[2];
    char buf[16];

    int ep = epoll_create1(EPOLL_CLOEXEC);
    REQUIRE(ep >= 0);
    CHECK(fcntl(ep, F_GETFD) == FD_CLOEXEC);
    REQUIRE(pipe(p) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);                  /* empty set: nothing, no blocking */
    CHECK(add(ep, p[0], EPOLLIN, 0xdeadbeefcafef00dULL) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);

    CHECK(write(p[1], "x", 1) == 1);
    memset(ev, 0, sizeof ev);
    CHECK(wait_ev(ep, ev, 8, 1000) == 1);
    CHECK(ev[0].events == EPOLLIN && ev[0].data.u64 == 0xdeadbeefcafef00dULL);
    CHECK(wait_ev(ep, ev, 8, 0) == 1);                  /* level-triggered: still reported */
    CHECK(read(p[0], buf, sizeof buf) == 1);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);

    /* The write end is writable straight away. */
    CHECK(add(ep, p[1], EPOLLOUT, 2) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 1 && ev[0].events == EPOLLOUT && ev[0].data.u64 == 2);

    /* Errors. */
    errno = 0;
    CHECK(add(ep, p[0], EPOLLIN, 0) == -1 && errno == EEXIST);
    errno = 0;
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, 0x7ffe, NULL) == -1 && errno == EBADF);
    int unrelated = dup(p[0]);
    errno = 0;
    CHECK(mod(ep, unrelated, EPOLLIN, 0) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, unrelated, NULL) == -1 && errno == ENOENT);
    close(unrelated);
    errno = 0;
    CHECK(add(ep, ep, EPOLLIN, 0) == -1 && errno == EINVAL);        /* itself */
    errno = 0;
    CHECK(add(p[0], p[1], EPOLLIN, 0) == -1 && errno == EINVAL);    /* not an epoll fd */
    errno = 0;
    CHECK(epoll_wait(ep, ev, 0, 0) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(epoll_create1(0x40000000) == -1 && errno == EINVAL);

    /* MOD changes both the interest set and the cookie; DEL removes. */
    CHECK(write(p[1], "y", 1) == 1);
    CHECK(mod(ep, p[1], 0, 2) == 0);                    /* no events wanted from the write end */
    CHECK(mod(ep, p[0], EPOLLIN, 77) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 1 && ev[0].data.u64 == 77);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[0], NULL) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);
    CHECK(add(ep, p[0], EPOLLIN, 78) == 0);             /* and it can be added again */
    CHECK(wait_ev(ep, ev, 8, 0) == 1 && ev[0].data.u64 == 78);
    CHECK(read(p[0], buf, sizeof buf) == 1);

    /* Hang-up: the last writer closes. EPOLLHUP is reported even if not asked for. */
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[1], NULL) == 0);
    close(p[1]);
    CHECK(wait_ev(ep, ev, 8, 1000) == 1 && (ev[0].events & EPOLLHUP) && ev[0].data.u64 == 78);
    CHECK(read(p[0], buf, sizeof buf) == 0);

    /* Closing the (only) descriptor of a registered file removes it from the set. */
    close(p[0]);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);
    REQUIRE(pipe(p) == 0);
    CHECK(write(p[1], "z", 1) == 1);
    CHECK(add(ep, p[0], EPOLLIN, 5) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 1);
    close(p[0]);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);
    close(p[1]);
    close(ep);
}

static void test_sockets(void)
{
    struct epoll_event ev[4];
    int sv[2];
    char buf[16];
    int ep = epoll_create1(0);
    REQUIRE(ep >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(add(ep, sv[0], EPOLLIN | EPOLLOUT | EPOLLRDHUP, 1) == 0);
    CHECK(wait_ev(ep, ev, 4, 0) == 1 && ev[0].events == EPOLLOUT);
    CHECK(write(sv[1], "data", 4) == 4);
    CHECK(wait_ev(ep, ev, 4, 0) == 1 && ev[0].events == (EPOLLIN | EPOLLOUT));
    CHECK(read(sv[0], buf, sizeof buf) == 4);

    /* Peer half-closes: readable (EOF) + RDHUP, but not a full hang-up yet. */
    CHECK(shutdown(sv[1], SHUT_WR) == 0);
    CHECK(wait_ev(ep, ev, 4, 0) == 1);
    CHECK((ev[0].events & EPOLLIN) && (ev[0].events & EPOLLRDHUP) && !(ev[0].events & EPOLLHUP));
    /* Peer closes completely: EPOLLHUP as well. */
    close(sv[1]);
    CHECK(wait_ev(ep, ev, 4, 0) == 1);
    CHECK((ev[0].events & EPOLLIN) && (ev[0].events & EPOLLRDHUP) && (ev[0].events & EPOLLHUP));
    CHECK(read(sv[0], buf, sizeof buf) == 0);
    close(sv[0]);

    /* A listening socket turns readable when a connection is waiting. */
    char name[64];
    snprintf(name, sizeof name, "@t_epoll.basic.%d", (int)getpid());
    int l = unix_listen(SOCK_STREAM, name, 4);
    REQUIRE(l >= 0);
    CHECK(add(ep, l, EPOLLIN, 9) == 0);
    CHECK(wait_ev(ep, ev, 4, 0) == 0);
    int c = unix_connect(SOCK_STREAM, name);
    REQUIRE(c >= 0);
    CHECK(wait_ev(ep, ev, 4, 1000) == 1 && ev[0].data.u64 == 9 && (ev[0].events & EPOLLIN));
    int a = accept(l, NULL, NULL);
    CHECK(a >= 0);
    CHECK(wait_ev(ep, ev, 4, 0) == 0);
    close(a), close(c), close(l), close(ep);
}

/* One of everything in a single set. */
static void test_mixed(void)
{
    enum { PIPE = 1, SOCK, EVENT, TIMER, SIGNAL, KINDS = SIGNAL };
    struct epoll_event ev[8];
    int p[2], sv[2], seen[KINDS + 1] = { 0 };
    sigset_t mask, old;
    uint64_t v;

    int ep = epoll_create1(0);
    REQUIRE(ep >= 0 && pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int efd = eventfd(0, EFD_NONBLOCK);
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    REQUIRE(sigprocmask(SIG_BLOCK, &mask, &old) == 0);
    int sfd = signalfd(-1, &mask, SFD_NONBLOCK);
    REQUIRE(efd >= 0 && tfd >= 0 && sfd >= 0);
    CHECK(add(ep, p[0], EPOLLIN, PIPE) == 0 && add(ep, sv[0], EPOLLIN, SOCK) == 0);
    CHECK(add(ep, efd, EPOLLIN, EVENT) == 0 && add(ep, tfd, EPOLLIN, TIMER) == 0);
    CHECK(add(ep, sfd, EPOLLIN, SIGNAL) == 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);

    /* A child makes four of them ready at staggered times; the timer does the fifth. */
    struct itimerspec t = { { 0, 0 }, { 0, 60 * 1000000L } };
    CHECK(timerfd_settime(tfd, 0, &t, NULL) == 0);
    pid_t parent = getpid();
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        uint64_t one = 1;
        sleep_ms(10);
        CHILD_CHECK(write(p[1], "p", 1) == 1, 10);
        sleep_ms(10);
        CHILD_CHECK(write(sv[1], "s", 1) == 1, 11);
        sleep_ms(10);
        CHILD_CHECK(write(efd, &one, sizeof one) == 8, 12);
        sleep_ms(10);
        CHILD_CHECK(kill(parent, SIGUSR1) == 0, 13);
        _exit(0);
    }
    int distinct = 0;
    long long t0 = now_ms();
    while (distinct < KINDS && now_ms() - t0 < 5000) {
        int n = wait_ev(ep, ev, 8, 1000);
        for (int i = 0; i < n; i++) {
            int k = (int)ev[i].data.u64;
            char c;
            struct signalfd_siginfo si;
            CHECK(k >= 1 && k <= KINDS && (ev[i].events & EPOLLIN));
            if (k < 1 || k > KINDS)
                continue;
            /* Consume, so the level-triggered set goes quiet again. */
            if (k == PIPE)
                CHECK(read(p[0], &c, 1) == 1 && c == 'p');
            else if (k == SOCK)
                CHECK(read(sv[0], &c, 1) == 1 && c == 's');
            else if (k == EVENT)
                CHECK(read(efd, &v, sizeof v) == 8 && v == 1);
            else if (k == TIMER)
                CHECK(read(tfd, &v, sizeof v) == 8 && v == 1);
            else
                CHECK(read(sfd, &si, sizeof si) == (ssize_t)sizeof si && si.ssi_signo == SIGUSR1);
            if (!seen[k]++)
                distinct++;
        }
    }
    CHECK(distinct == KINDS);
    for (int k = 1; k <= KINDS; k++)
        CHECK(seen[k] == 1);
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(wait_ev(ep, ev, 8, 0) == 0);
    close(p[0]), close(p[1]), close(sv[0]), close(sv[1]), close(efd), close(tfd), close(sfd), close(ep);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
}

static void test_oneshot(void)
{
    struct epoll_event ev[4];
    uint64_t v = 1;
    int ep = epoll_create1(0);
    int efd = eventfd(0, EFD_NONBLOCK);
    REQUIRE(ep >= 0 && efd >= 0);
    CHECK(add(ep, efd, EPOLLIN | EPOLLONESHOT, 11) == 0);
    CHECK(write(efd, &v, sizeof v) == 8);
    CHECK(wait_ev(ep, ev, 4, 0) == 1 && ev[0].data.u64 == 11);
    CHECK(wait_ev(ep, ev, 4, 0) == 0);                  /* disarmed after one report... */
    CHECK(write(efd, &v, sizeof v) == 8);
    CHECK(wait_ev(ep, ev, 4, 30) == 0);                 /* ...even for new activity */
    errno = 0;
    CHECK(add(ep, efd, EPOLLIN, 0) == -1 && errno == EEXIST);       /* still registered though */
    CHECK(mod(ep, efd, EPOLLIN | EPOLLONESHOT, 12) == 0);           /* re-arm */
    CHECK(wait_ev(ep, ev, 4, 0) == 1 && ev[0].data.u64 == 12);
    CHECK(wait_ev(ep, ev, 4, 0) == 0);
    CHECK(read(efd, &v, sizeof v) == 8 && v == 2);
    CHECK(mod(ep, efd, EPOLLIN | EPOLLONESHOT, 13) == 0);           /* armed, but nothing to report */
    CHECK(wait_ev(ep, ev, 4, 0) == 0);
    v = 1;
    CHECK(write(efd, &v, sizeof v) == 8);
    CHECK(wait_ev(ep, ev, 4, 0) == 1 && ev[0].data.u64 == 13);
    /* EPOLLET is accepted on both kernels (and at least reports a first event). */
    CHECK(mod(ep, efd, EPOLLIN | EPOLLET, 14) == 0);
    CHECK(write(efd, &v, sizeof v) == 8);
    CHECK(wait_ev(ep, ev, 4, 0) == 1 && ev[0].data.u64 == 14);
    close(efd);
    close(ep);
}

static void test_nested(void)
{
    struct epoll_event ev[4];
    int p[2];
    char c;
    int inner = epoll_create1(0), outer = epoll_create1(0);
    REQUIRE(inner >= 0 && outer >= 0 && pipe(p) == 0);
    CHECK(add(inner, p[0], EPOLLIN, 1) == 0);
    CHECK(add(outer, inner, EPOLLIN, 2) == 0);
    struct pollfd pfd = { inner, POLLIN, 0 };
    CHECK(wait_ev(outer, ev, 4, 0) == 0 && poll(&pfd, 1, 0) == 0);
    CHECK(write(p[1], "n", 1) == 1);
    /* The inner set has something to report, so it is itself "readable". */
    CHECK(wait_ev(outer, ev, 4, 1000) == 1 && ev[0].data.u64 == 2 && (ev[0].events & EPOLLIN));
    CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));
    fd_set rs;
    struct timeval tv = { 0, 0 };
    FD_ZERO(&rs);
    FD_SET(inner, &rs);
    CHECK(select(inner + 1, &rs, NULL, NULL, &tv) == 1 && FD_ISSET(inner, &rs));
    CHECK(wait_ev(inner, ev, 4, 0) == 1 && ev[0].data.u64 == 1);
    CHECK(read(p[0], &c, 1) == 1);
    CHECK(wait_ev(outer, ev, 4, 0) == 0);
    /* The same file in two independent sets is reported by both. */
    int second = epoll_create1(0);
    REQUIRE(second >= 0);
    CHECK(add(second, p[0], EPOLLIN, 3) == 0);
    CHECK(write(p[1], "m", 1) == 1);
    CHECK(wait_ev(inner, ev, 4, 0) == 1 && ev[0].data.u64 == 1);
    CHECK(wait_ev(second, ev, 4, 0) == 1 && ev[0].data.u64 == 3);
    close(second), close(inner), close(outer), close(p[0]), close(p[1]);
}

static void test_timeout(void)
{
    struct epoll_event ev[4];
    int p[2];
    int ep = epoll_create1(0);
    REQUIRE(ep >= 0 && pipe(p) == 0);
    CHECK(add(ep, p[0], EPOLLIN, 1) == 0);

    long long t0 = now_ms();
    CHECK(wait_ev(ep, ev, 4, 100) == 0);
    long long dt = now_ms() - t0;
    CHECK(dt >= 90 && dt < 5000);
    if (dt < 90 || dt >= 5000)
        printf("t_epoll: epoll_wait(100 ms) returned after %lld ms\n", dt);
    t0 = now_ms();
    CHECK(wait_ev(ep, ev, 4, 0) == 0 && now_ms() - t0 < 2000);

    sigset_t none;
    sigemptyset(&none);
    t0 = now_ms();
    int n;
    while ((n = epoll_pwait(ep, ev, 4, 50, &none)) == -1 && errno == EINTR)
        ;
    dt = now_ms() - t0;
    CHECK(n == 0 && dt >= 40 && dt < 5000);

    /* An event ends the wait early: woken by the writer, not by the timeout. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        sleep_ms(50);
        _exit(write(p[1], "w", 1) == 1 ? 0 : 10);
    }
    t0 = now_ms();
    CHECK(wait_ev(ep, ev, 4, 10000) == 1);
    dt = now_ms() - t0;
    CHECK(dt >= 40 && dt < 5000);
    CHECK_CHILD_EXIT(pid, 0);

    close(p[0]), close(p[1]), close(ep);
}

static void test_many(void)
{
    enum { WANT = 200 };
    static int rd[WANT], wr[WANT];
    static unsigned char hit[WANT];
    struct epoll_event ev[64];
    struct rlimit rl;
    int count = WANT;

    /* Two descriptors per pipe: stay inside the descriptor limit if it is small. */
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < 2 * WANT + 32)
        count = (int)(rl.rlim_cur - 32) / 2;
    if (count < WANT)
        printf("t_epoll: RLIMIT_NOFILE is %ld, using %d pipes instead of %d\n", (long)rl.rlim_cur, count, WANT);
    REQUIRE(count >= 8);

    int ep = epoll_create1(0);
    REQUIRE(ep >= 0);
    for (int i = 0; i < count; i++) {
        int p[2];
        REQUIRE(pipe(p) == 0);
        rd[i] = p[0];
        wr[i] = p[1];
        REQUIRE(add(ep, rd[i], EPOLLIN, 1000 + (uint64_t)i) == 0);
    }
    CHECK(wait_ev(ep, ev, 64, 0) == 0);

    /* Make every 3rd ready: more than one epoll_wait batch can hold. */
    int expected = 0, got = 0, wrong = 0;
    for (int i = 0; i < count; i += 3) {
        CHECK(write(wr[i], "!", 1) == 1);
        expected++;
    }
    int n = wait_ev(ep, ev, 64, 0);
    CHECK(n == (expected < 64 ? expected : 64));        /* maxevents caps one call */
    while (n > 0) {
        for (int i = 0; i < n; i++) {
            int idx = (int)ev[i].data.u64 - 1000;
            char c;
            if (idx < 0 || idx >= count || idx % 3 != 0 || hit[idx]) {
                wrong++;
                continue;
            }
            hit[idx] = 1;
            got++;
            if (read(rd[idx], &c, 1) != 1)              /* drain so it is not reported again */
                wrong++;
        }
        n = wait_ev(ep, ev, 64, 0);
    }
    CHECK(got == expected && wrong == 0);

    /* poll() over the same crowd. */
    static struct pollfd pfd[WANT];
    for (int i = 0; i < count; i++)
        pfd[i] = (struct pollfd){ rd[i], POLLIN, 0 };
    CHECK(poll(pfd, (nfds_t)count, 0) == 0);
    CHECK(write(wr[count - 1], "a", 1) == 1 && write(wr[0], "b", 1) == 1);
    CHECK(poll(pfd, (nfds_t)count, 0) == 2);
    CHECK((pfd[0].revents & POLLIN) && (pfd[count - 1].revents & POLLIN) && pfd[1].revents == 0);

    for (int i = 0; i < count; i++) {
        close(rd[i]);
        close(wr[i]);
    }
    CHECK(wait_ev(ep, ev, 64, 0) == 0);
    close(ep);
}

static void test_select_poll(void)
{
    int p[2], q[2];
    fd_set rs, ws;
    struct timeval tv;
    struct timespec ts;
    char buf[8], fpath[64];

    REQUIRE(pipe(p) == 0 && pipe(q) == 0);
    int maxfd = (p[0] > q[1] ? p[0] : q[1]) + 1;
    if (maxfd < p[1] + 1)
        maxfd = p[1] + 1;
    if (maxfd < q[0] + 1)
        maxfd = q[0] + 1;

    /* select: nothing readable, the write ends are writable. */
    FD_ZERO(&rs);
    FD_ZERO(&ws);
    FD_SET(p[0], &rs);
    FD_SET(q[0], &rs);
    FD_SET(p[1], &ws);
    tv = (struct timeval){ 0, 0 };
    CHECK(select(maxfd, &rs, &ws, NULL, &tv) == 1);
    CHECK(!FD_ISSET(p[0], &rs) && !FD_ISSET(q[0], &rs) && FD_ISSET(p[1], &ws));

    CHECK(write(q[1], "q", 1) == 1);
    FD_ZERO(&rs);
    FD_SET(p[0], &rs);
    FD_SET(q[0], &rs);
    CHECK(select(maxfd, &rs, NULL, NULL, NULL) == 1);   /* no timeout: returns as one is ready */
    CHECK(!FD_ISSET(p[0], &rs) && FD_ISSET(q[0], &rs));
    CHECK(read(q[0], buf, sizeof buf) == 1);

    /* select timeout: sets are cleared, the wait is honoured. */
    FD_ZERO(&rs);
    FD_SET(p[0], &rs);
    tv = (struct timeval){ 0, 60000 };
    long long t0 = now_ms();
    CHECK(select(maxfd, &rs, NULL, NULL, &tv) == 0);
    long long dt = now_ms() - t0;
    CHECK(!FD_ISSET(p[0], &rs) && dt >= 50 && dt < 5000);
    /* select as a sleep, with no descriptors at all. */
    tv = (struct timeval){ 0, 30000 };
    t0 = now_ms();
    CHECK(select(0, NULL, NULL, NULL, &tv) == 0 && now_ms() - t0 >= 20);
    errno = 0;
    FD_ZERO(&rs);
    FD_SET(maxfd + 50, &rs);                            /* not an open descriptor */
    tv = (struct timeval){ 0, 0 };
    CHECK(select(maxfd + 51, &rs, NULL, NULL, &tv) == -1 && errno == EBADF);

    /* pselect (pselect6): timespec timeout, optional signal mask. */
    sigset_t none;
    sigemptyset(&none);
    FD_ZERO(&rs);
    FD_SET(p[0], &rs);
    ts = (struct timespec){ 0, 40 * 1000000L };
    t0 = now_ms();
    CHECK(pselect(maxfd, &rs, NULL, NULL, &ts, &none) == 0);
    dt = now_ms() - t0;
    CHECK(dt >= 30 && dt < 5000);
    CHECK(write(p[1], "p", 1) == 1);
    FD_ZERO(&rs);
    FD_SET(p[0], &rs);
    ts = (struct timespec){ 5, 0 };
    CHECK(pselect(maxfd, &rs, NULL, NULL, &ts, NULL) == 1 && FD_ISSET(p[0], &rs));

    /* ppoll: same, in poll clothing. */
    struct pollfd pfd[3] = { { p[0], POLLIN, 0 }, { q[0], POLLIN, 0 }, { -1, POLLIN, 0 } };
    ts = (struct timespec){ 5, 0 };
    CHECK(ppoll(pfd, 3, &ts, &none) == 1);
    CHECK(pfd[0].revents == POLLIN && pfd[1].revents == 0 && pfd[2].revents == 0);  /* fd -1 is skipped */
    CHECK(read(p[0], buf, sizeof buf) == 1);
    ts = (struct timespec){ 0, 40 * 1000000L };
    t0 = now_ms();
    CHECK(ppoll(pfd, 2, &ts, NULL) == 0);
    dt = now_ms() - t0;
    CHECK(dt >= 30 && dt < 5000);

    /* poll: woken by a writer in another process well before the timeout. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        sleep_ms(40);
        _exit(write(q[1], "c", 1) == 1 ? 0 : 10);
    }
    t0 = now_ms();
    int r;
    while ((r = poll(pfd, 2, 10000)) == -1 && errno == EINTR)
        ;
    dt = now_ms() - t0;
    CHECK(r == 1 && pfd[1].revents == POLLIN && dt >= 30 && dt < 5000);
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(read(q[0], buf, sizeof buf) == 1);

    /* POLLHUP when the writer is gone, POLLNVAL for a closed fd, POLLERR for a
     * pipe nobody reads. */
    close(p[1]);
    pfd[0].revents = 0;
    CHECK(poll(pfd, 1, 0) == 1 && (pfd[0].revents & POLLHUP));
    close(q[0]);
    struct pollfd w = { q[1], POLLOUT, 0 };
    CHECK(poll(&w, 1, 0) == 1 && (w.revents & POLLERR));
    close(q[1]);
    w.revents = 0;
    CHECK(poll(&w, 1, 0) == 1 && w.revents == POLLNVAL);
    close(p[0]);

    /* Regular files, /dev/null: always ready. */
    snprintf(fpath, sizeof fpath, "/tmp/t_epoll.%d", (int)getpid());
    int f = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    REQUIRE(f >= 0);
    struct pollfd fp = { f, POLLIN | POLLOUT, 0 };
    CHECK(poll(&fp, 1, 0) == 1 && (fp.revents & POLLIN) && (fp.revents & POLLOUT));
    FD_ZERO(&rs);
    FD_SET(f, &rs);
    tv = (struct timeval){ 0, 0 };
    CHECK(select(f + 1, &rs, NULL, NULL, &tv) == 1);
    close(f);
    CHECK(unlink(fpath) == 0);
    f = open("/dev/null", O_RDWR);
    fp = (struct pollfd){ f, POLLIN | POLLOUT, 0 };
    CHECK(poll(&fp, 1, 0) == 1 && (fp.revents & POLLOUT));
    close(f);
}

/* ---- the classic single-threaded event loop -------------------------------- */
#define CLIENTS 5
#define LISTENER_TAG UINT64_MAX

/* Accepts and echoes (upper-cased) until CLIENTS connections have closed.
 * Everything is non-blocking; the only place it ever sleeps is epoll_wait. */
static void echo_server(int l)
{
    struct epoll_event ev[16];
    int ep = epoll_create1(EPOLL_CLOEXEC), closed = 0, live = 0, peak = 0;
    if (ep < 0 || add(ep, l, EPOLLIN, LISTENER_TAG) != 0)
        _exit(20);
    while (closed < CLIENTS) {
        int n = wait_ev(ep, ev, 16, 10000);
        if (n <= 0)
            _exit(21);                          /* nothing for 10 s: stuck */
        for (int i = 0; i < n; i++) {
            if (ev[i].data.u64 == LISTENER_TAG) {
                for (;;) {                      /* take everything that is pending */
                    int c = accept4(l, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (c < 0) {
                        if (errno == EAGAIN)
                            break;
                        _exit(22);
                    }
                    if (add(ep, c, EPOLLIN | EPOLLRDHUP, (uint64_t)c) != 0)
                        _exit(23);
                    if (++live > peak)
                        peak = live;
                }
                continue;
            }
            int c = (int)ev[i].data.u64;
            char buf[256];
            for (;;) {
                ssize_t got = read(c, buf, sizeof buf);
                if (got > 0) {
                    for (ssize_t k = 0; k < got; k++)
                        buf[k] = (char)toupper((unsigned char)buf[k]);
                    if (write_all(c, buf, (size_t)got) != got)
                        _exit(24);
                } else if (got == 0) {
                    if (epoll_ctl(ep, EPOLL_CTL_DEL, c, NULL) != 0)
                        _exit(25);
                    close(c);
                    closed++;
                    live--;
                    break;
                } else if (errno == EAGAIN) {
                    break;
                } else if (errno != EINTR) {
                    _exit(26);
                }
            }
        }
    }
    _exit(peak == CLIENTS ? 0 : 27);
}

static void test_event_loop(void)
{
    char name[64], buf[64], msg[64];
    int c[CLIENTS];
    snprintf(name, sizeof name, "@t_epoll.loop.%d", (int)getpid());
    int l = unix_listen(SOCK_STREAM | SOCK_NONBLOCK, name, 16);
    REQUIRE(l >= 0);
    pid_t srv = fork();
    REQUIRE(srv >= 0);
    if (srv == 0)
        echo_server(l);
    close(l);

    for (int i = 0; i < CLIENTS; i++) {
        c[i] = unix_connect(SOCK_STREAM, name);
        REQUIRE(c[i] >= 0);
    }
    /* Interleaved conversations, several rounds, served by the one loop. */
    for (int round = 0; round < 4; round++) {
        for (int i = CLIENTS - 1; i >= 0; i--) {
            int len = snprintf(msg, sizeof msg, "client %d round %d", i, round);
            CHECK(write(c[i], msg, (size_t)len) == len);
        }
        for (int i = 0; i < CLIENTS; i++) {
            int len = snprintf(msg, sizeof msg, "CLIENT %d ROUND %d", i, round);
            CHECK(read_all(c[i], buf, (size_t)len) == len && memcmp(buf, msg, (size_t)len) == 0);
        }
    }
    for (int i = 0; i < CLIENTS; i++)
        close(c[i]);
    CHECK_CHILD_EXIT(srv, 0);
}

/* Several threads scanning their own epoll sets at the same moment (SMP): a scan must never be skipped.  The nesting guard used to be one
 * global counter, so with more than MAX_NESTING concurrent epoll_wait callers some of them saw "no events" for a ready descriptor
 * (Mono's thread pool and HttpListener stalled).  Every set below has one always-readable eventfd, so epoll_wait(timeout 0) must say 1. */
#define SCAN_THREADS 8
#define SCAN_LOOPS 20000
static volatile int scan_bad;
static void *scan_thread(void *arg)
{
    (void)arg;
    int ep = epoll_create1(0), ev = eventfd(1, 0);
    struct epoll_event e = { .events = EPOLLIN };
    if (ep < 0 || ev < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, ev, &e) < 0) { __sync_fetch_and_add(&scan_bad, 1000000); return NULL; }
    for (int i = 0; i < SCAN_LOOPS; i++) {
        struct epoll_event out;
        if (epoll_wait(ep, &out, 1, 0) != 1) __sync_fetch_and_add(&scan_bad, 1);
    }
    close(ev); close(ep);
    return NULL;
}

static void test_concurrent_scan(void)
{
    pthread_t t[SCAN_THREADS];
    for (int i = 0; i < SCAN_THREADS; i++) REQUIRE(pthread_create(&t[i], NULL, scan_thread, NULL) == 0);
    for (int i = 0; i < SCAN_THREADS; i++) pthread_join(t[i], NULL);
    CHECK(scan_bad == 0);
}

int main(void)
{
    TEST_INIT("t_epoll");
    test_concurrent_scan();
    test_basic();
    test_sockets();
    test_mixed();
    test_oneshot();
    test_nested();
    test_timeout();
    test_many();
    test_select_poll();
    test_event_loop();
    TEST_DONE();
}
