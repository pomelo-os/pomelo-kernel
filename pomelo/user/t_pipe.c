/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* pipes: data transfer, EOF, blocking, EPIPE/SIGPIPE, O_NONBLOCK, redirection. */
#define _GNU_SOURCE
#include "test.h"
#include <poll.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>

#define BIG_LEN (2u << 20)                  /* per direction; far beyond pipe capacity */

/* Deterministic byte stream + FNV-1a checksum. */
static uint32_t lcg_state;
static void fill(unsigned char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        lcg_state = lcg_state * 1664525u + 1013904223u;
        buf[i] = (unsigned char)(lcg_state >> 24);
    }
}

static uint64_t fnv(uint64_t h, const unsigned char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        h = (h ^ buf[i]) * 0x100000001b3ULL;
    return h;
}
#define FNV_INIT 0xcbf29ce484222325ULL

/* Writer: odd-sized chunks. Returns the checksum of what was sent. */
static uint64_t send_stream(int fd, int *ok)
{
    static unsigned char buf[70001];
    uint64_t h = FNV_INIT;
    size_t left = BIG_LEN;
    lcg_state = 12345;
    while (left) {
        size_t n = left < sizeof buf ? left : sizeof buf;
        fill(buf, n);
        h = fnv(h, buf, n);
        if (write_all(fd, buf, n) != (ssize_t)n) {
            *ok = 0;
            break;
        }
        left -= n;
    }
    return h;
}

/* Reader: small, differently-sized reads until EOF. */
static uint64_t recv_stream(int fd, size_t *total)
{
    static unsigned char buf[12289];
    uint64_t h = FNV_INIT;
    *total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        h = fnv(h, buf, (size_t)n);
        *total += (size_t)n;
    }
    return h;
}

static uint64_t expected_sum(void)
{
    static unsigned char buf[4096];
    uint64_t h = FNV_INIT;
    lcg_state = 12345;
    for (size_t left = BIG_LEN; left; left -= sizeof buf) {
        fill(buf, sizeof buf);
        h = fnv(h, buf, sizeof buf);
    }
    return h;
}

static void test_basic(void)
{
    int down[2], up[2];
    char buf[64];
    REQUIRE(pipe(down) == 0 && pipe(up) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(down[1]);
        close(up[0]);
        char b[64];
        ssize_t n = read(down[0], b, sizeof b);     /* blocks until the parent writes */
        CHILD_CHECK(n == 5 && memcmp(b, "ping!", 5) == 0, 10);
        CHILD_CHECK(write(up[1], "pong!!", 6) == 6, 11);
        /* Parent closes its write end: we must see EOF, not block. */
        CHILD_CHECK(read(down[0], b, sizeof b) == 0, 12);
        _exit(0);
    }
    close(down[0]);
    close(up[1]);
    sleep_ms(20);                                   /* let the child block in read() first */
    CHECK(write(down[1], "ping!", 5) == 5);
    CHECK(read(up[0], buf, sizeof buf) == 6 && memcmp(buf, "pong!!", 6) == 0);
    close(down[1]);
    /* Child exits, closing the last writer of `up`: EOF here as well. */
    CHECK(read(up[0], buf, sizeof buf) == 0);
    CHECK(read(up[0], buf, sizeof buf) == 0);       /* and EOF is sticky */
    CHECK_CHILD_EXIT(pid, 0);
    close(up[0]);

    /* Data written before the writer closed is still delivered, then EOF. */
    int p[2];
    REQUIRE(pipe(p) == 0);
    CHECK(write(p[1], "abc", 3) == 3);
    CHECK(write(p[1], "def", 3) == 3);
    close(p[1]);
    CHECK(read(p[0], buf, 4) == 4 && memcmp(buf, "abcd", 4) == 0);
    CHECK(read(p[0], buf, sizeof buf) == 2 && memcmp(buf, "ef", 2) == 0);
    CHECK(read(p[0], buf, sizeof buf) == 0);
    close(p[0]);

    /* Errors on the wrong end / a closed fd. */
    REQUIRE(pipe(p) == 0);
    errno = 0;
    CHECK(write(p[0], "x", 1) == -1 && errno == EBADF);
    errno = 0;
    CHECK(read(p[1], buf, 1) == -1 && errno == EBADF);
    close(p[0]);
    close(p[1]);
    errno = 0;
    CHECK(read(p[0], buf, 1) == -1 && errno == EBADF);
}

static void test_big(void)
{
    int p[2], ok = 1;
    size_t total = 0;
    uint64_t want = expected_sum();

    /* child -> parent */
    REQUIRE(pipe(p) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(p[0]);
        uint64_t h = send_stream(p[1], &ok);
        _exit(ok && h == want ? 0 : 20);
    }
    close(p[1]);
    uint64_t got = recv_stream(p[0], &total);
    CHECK(total == BIG_LEN);
    CHECK(got == want);
    close(p[0]);
    CHECK_CHILD_EXIT(pid, 0);

    /* parent -> child (the child is the slow reader this time) */
    REQUIRE(pipe(p) == 0);
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(p[1]);
        size_t t;
        uint64_t h = recv_stream(p[0], &t);
        _exit(t != BIG_LEN ? 21 : h != want ? 22 : 0);
    }
    close(p[0]);
    CHECK(send_stream(p[1], &ok) == want && ok);
    close(p[1]);
    CHECK_CHILD_EXIT(pid, 0);
}

static void test_epipe(void)
{
    int p[2];

    /* Ignored SIGPIPE: write fails with EPIPE. */
    REQUIRE(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    REQUIRE(pipe(p) == 0);
    close(p[0]);
    errno = 0;
    CHECK(write(p[1], "x", 1) == -1 && errno == EPIPE);
    close(p[1]);
    REQUIRE(signal(SIGPIPE, SIG_DFL) != SIG_ERR);

    /* Default SIGPIPE: the writer is killed. */
    REQUIRE(pipe(p) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
        close(p[0]);
        usleep(100000);                             /* let the parent close its read end first */
        ssize_t n = write(p[1], "x", 1);
        _exit(n == -1 ? 30 : 31);                   /* should never get here */
    }
    close(p[0]);
    close(p[1]);
    int st = wait_for(pid);
    CHECK(killed_by(st, SIGPIPE));
    if (!killed_by(st, SIGPIPE))
        printf("t_pipe: writer to a reader-less pipe ended with status %#x\n", st);

    /* A writer blocked on a full pipe is woken with EPIPE when the reader goes away. */
    REQUIRE(pipe(p) == 0);
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        static char block[4096];
        signal(SIGPIPE, SIG_IGN);
        close(p[0]);
        for (;;) {
            ssize_t n = write(p[1], block, sizeof block);
            if (n == -1 && errno == EINTR)
                continue;
            if (n == -1)
                _exit(errno == EPIPE ? 0 : 32);
        }
    }
    close(p[1]);
    sleep_ms(50);                                   /* child fills the pipe and blocks */
    close(p[0]);
    CHECK_CHILD_EXIT(pid, 0);
}

static void test_nonblock(void)
{
    int p[2];
    char buf[16];
    static char block[1024];

    REQUIRE(pipe2(p, O_NONBLOCK) == 0);
    CHECK((fcntl(p[0], F_GETFL) & O_NONBLOCK) && (fcntl(p[1], F_GETFL) & O_NONBLOCK));
    CHECK((fcntl(p[0], F_GETFL) & O_ACCMODE) == O_RDONLY);
    CHECK((fcntl(p[1], F_GETFL) & O_ACCMODE) == O_WRONLY);
    errno = 0;
    CHECK(read(p[0], buf, sizeof buf) == -1 && errno == EAGAIN);
    CHECK(write(p[1], "hi", 2) == 2);
    CHECK(read(p[0], buf, sizeof buf) == 2);
    errno = 0;
    CHECK(read(p[0], buf, sizeof buf) == -1 && errno == EAGAIN);

    /* Fill it: eventually EAGAIN instead of blocking; then everything can be drained. */
    size_t filled = 0, drained = 0;
    ssize_t n;
    while ((n = write(p[1], block, sizeof block)) > 0 && filled < (64u << 20))
        filled += (size_t)n;
    CHECK(n == -1 && errno == EAGAIN);
    CHECK(filled >= 4096);
    while ((n = read(p[0], block, sizeof block)) > 0)
        drained += (size_t)n;
    CHECK(n == -1 && errno == EAGAIN);
    CHECK(drained == filled);
    /* No writers left: EOF wins over EAGAIN. */
    close(p[1]);
    CHECK(read(p[0], buf, sizeof buf) == 0);
    close(p[0]);

    /* Same thing switched on after the fact with fcntl(F_SETFL). */
    REQUIRE(pipe(p) == 0);
    CHECK((fcntl(p[0], F_GETFL) & O_NONBLOCK) == 0);
    CHECK(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(fcntl(p[0], F_GETFL) & O_NONBLOCK);
    errno = 0;
    CHECK(read(p[0], buf, sizeof buf) == -1 && errno == EAGAIN);
    close(p[0]);
    close(p[1]);

    /* pipe2(O_CLOEXEC) sets the descriptor flag on both ends; plain pipe() does not. */
    REQUIRE(pipe2(p, O_CLOEXEC) == 0);
    CHECK(fcntl(p[0], F_GETFD) == FD_CLOEXEC && fcntl(p[1], F_GETFD) == FD_CLOEXEC);
    CHECK((fcntl(p[0], F_GETFL) & O_NONBLOCK) == 0);
    close(p[0]);
    close(p[1]);
}

static void test_redirect(void)
{
    int p[2];
    char out[256];
    static const char want[] = "hello from a raw Linux syscall (no libc)\n";
    char path[512];
    snprintf(path, sizeof path, "%s", bin_path("hello_raw"));

    /* Child's stdout becomes the pipe; it writes through fd 1 without knowing. */
    REQUIRE(pipe(p) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        CHILD_CHECK(dup2(p[1], 1) == 1, 40);
        close(p[0]);
        close(p[1]);
        CHILD_CHECK(write(1, "redirected\n", 11) == 11, 41);
        if (access(path, X_OK) == 0) {
            char *argv[] = { path, NULL };
            char *envp[] = { NULL };
            execve(path, argv, envp);
            _exit(42);
        }
        _exit(0);
    }
    close(p[1]);
    ssize_t n = read_all(p[0], out, sizeof out - 1);
    out[n < 0 ? 0 : n] = 0;
    close(p[0]);
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(strncmp(out, "redirected\n", 11) == 0);
    if (access(path, X_OK) == 0)
        CHECK(strcmp(out + 11, want) == 0);

    /* dup'ed write ends keep the pipe open until the last one closes. */
    REQUIRE(pipe(p) == 0);
    int w2 = dup(p[1]);
    REQUIRE(w2 >= 0);
    CHECK(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
    close(p[1]);
    errno = 0;
    CHECK(read(p[0], out, 1) == -1 && errno == EAGAIN);     /* w2 is still a writer */
    close(w2);
    CHECK(read(p[0], out, 1) == 0);
    close(p[0]);
}

/* A read end whose writers are gone and whose buffer is empty reports POLLHUP only, like Linux (not POLLIN): CoreCLR's
 * shutdown path polls such a pipe and spun for two seconds when POLLIN was set as well. */
static void test_poll_hup(void)
{
    int p[2];
    REQUIRE(pipe(p) == 0);
    struct pollfd f = { .fd = p[0], .events = POLLIN };
    CHECK(poll(&f, 1, 0) == 0 && f.revents == 0);
    CHECK(write(p[1], "x", 1) == 1);
    CHECK(poll(&f, 1, 0) == 1 && f.revents == POLLIN);
    close(p[1]);                                              /* data left and no writer: readable, and hung up */
    CHECK(poll(&f, 1, 0) == 1 && f.revents == (POLLIN | POLLHUP));
    char c;
    CHECK(read(p[0], &c, 1) == 1);
    CHECK(poll(&f, 1, 0) == 1 && f.revents == POLLHUP);       /* drained: POLLHUP, no POLLIN */
    CHECK(read(p[0], &c, 1) == 0);
    close(p[0]);
}

int main(void)
{
    TEST_INIT("t_pipe");
    test_poll_hup();
    test_basic();
    test_big();
    test_epipe();
    test_nonblock();
    test_redirect();
    TEST_DONE();
}
