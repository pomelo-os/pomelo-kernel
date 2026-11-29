/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Signals: handlers, masks, default actions, EINTR, nesting, SA_* flags. */
#define _GNU_SOURCE
#include "test.h"
#include <signal.h>

static volatile sig_atomic_t usr1_count, usr2_count, chld_count;
static volatile sig_atomic_t info_sig, info_si_signo, info_ok;
static volatile double handler_fp;
static volatile int ack_fd = -1;

/* Deliberately trashes SSE and x87 state so a kernel that does not save/restore
 * the FP context around a handler is caught by the interrupted computation. */
static void on_usr1(int sig)
{
    volatile double d = 3.0;
    volatile long double ld = 7.0L;
    for (int i = 0; i < 16; i++) {
        d = d * 1.5 + sig;
        ld = ld / 3.0L + d;
    }
    handler_fp = d + (double)ld;
    usr1_count++;
    /* Acknowledge to the sender, if it asked for that (standard signals do not
     * queue, so it must not send the next one before this one has been taken). */
    if (ack_fd >= 0) {
        int saved = errno;
        if (write(ack_fd, "a", 1) != 1)
            ack_fd = -1;
        errno = saved;
    }
}

static void on_usr2(int sig)
{
    (void)sig;
    usr2_count++;
}

static void on_chld(int sig)
{
    if (sig == SIGCHLD)
        chld_count++;
}

static void on_info(int sig, siginfo_t *si, void *uc)
{
    info_sig = sig;
    info_ok = si != NULL && uc != NULL;
    if (si)
        info_si_signo = si->si_signo;
}

static void set_handler(int sig, void (*fn)(int), int flags)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
    sa.sa_flags = flags;
    sigemptyset(&sa.sa_mask);
    REQUIRE(sigaction(sig, &sa, NULL) == 0);
}

/* A mix of SSE, x87 and integer work whose result is fully deterministic. */
static __attribute__((noinline)) double fp_chunk(unsigned long *isum)
{
    double a = 1.0, b = 0.5, c = 0.0;
    long double l = 1.0L;
    unsigned long x = 88172645463325252UL, s = 0;
    for (int i = 0; i < 20000; i++) {
        a = a * 1.0000001 + b;
        b = b * 0.999 + 1e-3;
        c += a / (b + 1.0);
        l = l * 1.00001L + 0.25L;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s += x & 0xff;
    }
    *isum = s ^ x;
    return a + c + (double)l;
}

static void test_basic(void)
{
    set_handler(SIGUSR1, on_usr1, 0);
    usr1_count = 0;

    volatile double before = 355.0 / 113.0;
    double x = before * 2.0;
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(usr1_count == 1);                     /* delivered before kill() returned */
    CHECK(x == before * 2.0 && x > 6.28 && x < 6.29);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(usr1_count == 2);
    CHECK(handler_fp > 0.0);

    /* Asynchronous delivery: a child peppers us with signals while we compute. */
    unsigned long ref_i, got_i;
    double ref = fp_chunk(&ref_i);
    enum { N = 20 };
    usr1_count = 0;
    int ack[2];
    REQUIRE(pipe(ack) == 0);
    pid_t parent = getpid();
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        char c;
        close(ack[1]);
        for (int i = 0; i < N; i++) {
            sleep_ms(2);                        /* let the parent get back to its loop */
            if (kill(parent, SIGUSR1) != 0)
                _exit(10);
            if (read(ack[0], &c, 1) != 1)       /* wait until its handler has run */
                _exit(11);
        }
        _exit(0);
    }
    close(ack[0]);
    ack_fd = ack[1];
    int st = 0, bad = 0, rounds = 0;
    pid_t r;
    while ((r = waitpid(pid, &st, WNOHANG)) == 0 || (r == -1 && errno == EINTR)) {
        double got = fp_chunk(&got_i);
        if (got != ref || got_i != ref_i)
            bad++;
        rounds++;
    }
    ack_fd = -1;
    close(ack[1]);
    CHECK(r == pid && exited_with(st, 0));
    CHECK(bad == 0);
    CHECK(usr1_count == N);
    if (bad || usr1_count != N)
        printf("t_signal: %d/%d corrupted rounds, %d of %d signals seen\n", bad, rounds, (int)usr1_count, N);
}

static void test_siginfo(void)
{
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_info;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    REQUIRE(sigaction(SIGUSR2, &sa, NULL) == 0);
    /* The kernel hands back what was installed. */
    REQUIRE(sigaction(SIGUSR2, NULL, &old) == 0);
    CHECK(old.sa_sigaction == on_info && (old.sa_flags & SA_SIGINFO));
    info_sig = info_si_signo = info_ok = 0;
    CHECK(raise(SIGUSR2) == 0);
    CHECK(info_sig == SIGUSR2);
    CHECK(info_ok);
    CHECK(info_si_signo == SIGUSR2);

    /* SIGKILL and SIGSTOP cannot be caught; bogus numbers are rejected. */
    errno = 0;
    CHECK(sigaction(SIGKILL, &sa, NULL) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(sigaction(SIGSTOP, &sa, NULL) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(sigaction(0, &sa, NULL) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(sigaction(65, &sa, NULL) == -1 && errno == EINVAL);
}

static void test_mask(void)
{
    sigset_t set, old, cur;
    set_handler(SIGUSR1, on_usr1, 0);
    set_handler(SIGUSR2, on_usr2, 0);
    usr1_count = usr2_count = 0;

    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &set, &old) == 0);
    CHECK(!sigismember(&old, SIGUSR1));
    CHECK(sigprocmask(SIG_BLOCK, NULL, &cur) == 0 && sigismember(&cur, SIGUSR1) && !sigismember(&cur, SIGUSR2));
    CHECK(raise(SIGUSR1) == 0);
    CHECK(raise(SIGUSR1) == 0);                 /* standard signals do not queue */
    CHECK(raise(SIGUSR2) == 0);                 /* not blocked: runs right away */
    CHECK(usr1_count == 0 && usr2_count == 1);
    volatile int spin = 0;
    for (int i = 0; i < 100000; i++)
        spin += i;
    CHECK(usr1_count == 0);                     /* still held back */
    CHECK(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0);
    CHECK(usr1_count == 1);                     /* delivered (once) on unblock */

    /* SIG_SETMASK restores; a blocked signal stays pending across the mask change. */
    CHECK(sigprocmask(SIG_SETMASK, &set, NULL) == 0);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(usr1_count == 1);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    CHECK(usr1_count == 2);

    /* The mask is inherited over fork; a pending signal is not. */
    CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
    CHECK(raise(SIGUSR1) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        sigset_t c;
        int before = usr1_count;
        CHILD_CHECK(sigprocmask(SIG_BLOCK, NULL, &c) == 0 && sigismember(&c, SIGUSR1), 10);
        CHILD_CHECK(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0, 11);
        _exit(usr1_count == before ? 0 : 12);   /* nothing was pending in the child */
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0);
    CHECK(usr1_count == 3);
}

static void test_ignore(void)
{
    REQUIRE(signal(SIGUSR2, SIG_IGN) != SIG_ERR);
    REQUIRE(signal(SIGTERM, SIG_IGN) != SIG_ERR);
    CHECK(raise(SIGUSR2) == 0);
    CHECK(kill(getpid(), SIGTERM) == 0);
    /* Ignored while blocked is discarded too, not delivered later under a new handler. */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
    CHECK(raise(SIGUSR2) == 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0);
    /* Signals whose default action is "ignore" do nothing either. */
    REQUIRE(signal(SIGCHLD, SIG_DFL) != SIG_ERR);
    CHECK(raise(SIGCHLD) == 0);
    CHECK(raise(SIGURG) == 0);
    CHECK(raise(SIGWINCH) == 0);
    /* Signal 0 only probes. */
    CHECK(kill(getpid(), 0) == 0);
    REQUIRE(signal(SIGTERM, SIG_DFL) != SIG_ERR);
    REQUIRE(signal(SIGUSR2, SIG_DFL) != SIG_ERR);
}

static void test_sigchld(void)
{
    set_handler(SIGCHLD, on_chld, 0);
    chld_count = 0;
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
        _exit(3);
    CHECK_CHILD_EXIT(pid, 3);                   /* wait_for() loops on EINTR */
    for (int i = 0; i < 200 && chld_count == 0; i++)
        sleep_ms(10);
    CHECK(chld_count == 1);
    REQUIRE(signal(SIGCHLD, SIG_DFL) != SIG_ERR);
}

static void test_default_actions(void)
{
    static const int sigs[] = { SIGTERM, SIGKILL, SIGINT, SIGUSR1, SIGHUP };
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
        /* Reset in the parent, before the fork: the child must never run with an
         * inherited handler, however early the signal arrives. */
        if (sigs[i] != SIGKILL)
            REQUIRE(signal(sigs[i], SIG_DFL) != SIG_ERR);
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0)
            for (;;)
                sleep_ms(50);
        CHECK(kill(pid, 0) == 0);
        CHECK(kill(pid, sigs[i]) == 0);
        int st = wait_for(pid);
        CHECK(killed_by(st, sigs[i]));
        if (!killed_by(st, sigs[i]))
            printf("t_signal: child sent signal %d ended with status %#x\n", sigs[i], st);
        errno = 0;
        CHECK(kill(pid, 0) == -1 && errno == ESRCH);            /* reaped: gone */
    }

    /* A process that signals itself dies of that signal; abort() means SIGABRT. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        signal(SIGUSR2, SIG_DFL);
        raise(SIGUSR2);
        _exit(0);
    }
    CHECK(killed_by(wait_for(pid), SIGUSR2));
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
        abort();
    CHECK(killed_by(wait_for(pid), SIGABRT));

    /* SIGKILL cannot be blocked or ignored. */
    int ready[2];
    char c;
    REQUIRE(pipe(ready) == 0);
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        sigset_t all;
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, NULL);
        signal(SIGKILL, SIG_IGN);
        close(ready[0]);
        if (write(ready[1], "r", 1) != 1)
            _exit(30);
        for (;;)
            sleep_ms(50);
    }
    close(ready[1]);
    CHECK(read(ready[0], &c, 1) == 1);          /* the child has blocked everything */
    close(ready[0]);
    CHECK(kill(pid, SIGTERM) == 0);             /* blocked: stays pending */
    sleep_ms(20);
    CHECK(waitpid(pid, NULL, WNOHANG) == 0);    /* ...and did not kill it */
    CHECK(kill(pid, SIGKILL) == 0);
    CHECK(killed_by(wait_for(pid), SIGKILL));

    /* A handled signal does not kill; the child reports back and exits normally. */
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        set_handler(SIGTERM, on_usr2, 0);
        usr2_count = 0;
        raise(SIGTERM);
        _exit(usr2_count == 1 ? 0 : 20);
    }
    CHECK_CHILD_EXIT(pid, 0);
}

/* No SA_RESTART on Pomelo, and none requested here: a blocked read must fail with EINTR. */
static void test_eintr(void)
{
    int data[2], ready[2];
    char c;
    REQUIRE(pipe(data) == 0 && pipe(ready) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        close(data[1]);
        set_handler(SIGUSR1, on_usr1, 0);
        usr1_count = 0;
        CHILD_CHECK(write(ready[1], "r", 1) == 1, 10);
        /* The parent keeps the write end open and never writes: only a signal ends this. */
        errno = 0;
        ssize_t n = read(data[0], &c, 1);
        CHILD_CHECK(n == -1, 11);
        CHILD_CHECK(errno == EINTR, 12);
        CHILD_CHECK(usr1_count >= 1, 13);
        _exit(0);
    }
    close(ready[1]);
    close(data[0]);
    CHECK(read(ready[0], &c, 1) == 1);
    /* Keep signalling until the child is gone, in case the first one lands before
     * it has entered read(). */
    int st = 0, tries = 0;
    pid_t r = 0;
    while (tries++ < 200) {
        sleep_ms(30);
        r = waitpid(pid, &st, WNOHANG);
        if (r != 0)
            break;
        kill(pid, SIGUSR1);
    }
    if (r == 0) {
        printf("t_signal: child never came back from read() with EINTR\n");
        kill(pid, SIGKILL);
        st = wait_for(pid);
        t_failures++;
    } else {
        CHECK(exited_with(st, 0));
        if (!exited_with(st, 0))
            printf("t_signal: EINTR child ended with status %#x\n", st);
    }
    close(ready[0]);
    close(data[1]);
}

/* Nesting ------------------------------------------------------------------ */
static volatile sig_atomic_t depth, max_depth, order[8], order_n;

static void note(int v)
{
    if (order_n < 8)
        order[order_n++] = v;
}

static void nest_outer(int sig)
{
    (void)sig;
    note(1);
    raise(SIGUSR2);                             /* different signal: interrupts us now */
    note(3);
}

static void nest_inner(int sig)
{
    (void)sig;
    note(2);
}

static void recurse(int sig)
{
    depth++;
    if (depth > max_depth)
        max_depth = depth;
    if (usr1_count++ == 0)
        raise(sig);                             /* same signal, from inside its handler */
    depth--;
}

static void test_nested(void)
{
    set_handler(SIGUSR1, nest_outer, 0);
    set_handler(SIGUSR2, nest_inner, 0);
    order_n = 0;
    CHECK(raise(SIGUSR1) == 0);
    CHECK(order_n == 3 && order[0] == 1 && order[1] == 2 && order[2] == 3);

    /* sa_mask holds the second signal back until the first handler returns. */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = nest_outer;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR2);
    REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0);
    order_n = 0;
    CHECK(raise(SIGUSR1) == 0);
    CHECK(order_n == 3 && order[0] == 1 && order[1] == 3 && order[2] == 2);
    sigset_t cur;
    CHECK(sigprocmask(SIG_BLOCK, NULL, &cur) == 0);
    CHECK(!sigismember(&cur, SIGUSR1) && !sigismember(&cur, SIGUSR2));   /* mask restored */

    /* Without SA_NODEFER the signal is blocked inside its own handler... */
    set_handler(SIGUSR1, recurse, 0);
    usr1_count = depth = max_depth = 0;
    CHECK(raise(SIGUSR1) == 0);
    CHECK(usr1_count == 2 && max_depth == 1 && depth == 0);
    /* ...with SA_NODEFER it recurses immediately. */
    set_handler(SIGUSR1, recurse, SA_NODEFER);
    usr1_count = depth = max_depth = 0;
    CHECK(raise(SIGUSR1) == 0);
    CHECK(usr1_count == 2 && max_depth == 2 && depth == 0);
}

static void test_resethand(void)
{
    struct sigaction cur;
    set_handler(SIGUSR1, on_usr1, SA_RESETHAND);
    usr1_count = 0;
    CHECK(raise(SIGUSR1) == 0);
    CHECK(usr1_count == 1);
    REQUIRE(sigaction(SIGUSR1, NULL, &cur) == 0);
    CHECK(cur.sa_handler == SIG_DFL);           /* one shot: back to the default */

    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        set_handler(SIGUSR1, on_usr1, SA_RESETHAND);
        raise(SIGUSR1);                         /* handled */
        raise(SIGUSR1);                         /* default action: terminate */
        _exit(0);
    }
    CHECK(killed_by(wait_for(pid), SIGUSR1));
}

/* Handlers are reset by exec only, never by fork. */
static void test_fork_inherits(void)
{
    set_handler(SIGUSR1, on_usr1, 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        usr1_count = 0;
        raise(SIGUSR1);
        _exit(usr1_count == 1 ? 0 : 10);
    }
    CHECK_CHILD_EXIT(pid, 0);
}

int main(void)
{
    TEST_INIT("t_signal");
    test_basic();
    test_siginfo();
    test_mask();
    test_ignore();
    test_sigchld();
    test_default_actions();
    test_eintr();
    test_nested();
    test_resethand();
    test_fork_inherits();
    TEST_DONE();
}
