/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* A miniature Wayland-style compositor/client pair, without libwayland.
 *
 * It strings together exactly the kernel features a wlroots-type compositor and
 * its clients lean on:
 *   - a listening AF_UNIX stream socket in an XDG_RUNTIME_DIR-like directory,
 *     next to a lock file, found by the client through $WAYLAND_DISPLAY-style lookup;
 *   - a single-threaded epoll loop in the server (listener, clients, timerfd,
 *     signalfd for a clean SIGTERM shutdown);
 *   - requests/events as small length-prefixed messages, sent with
 *     sendmsg(MSG_NOSIGNAL|MSG_DONTWAIT) and received with
 *     recvmsg(MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 *   - a pixel buffer created by the client with memfd_create, handed over as an
 *     SCM_RIGHTS descriptor and mapped MAP_SHARED on both sides (wl_shm);
 *   - "frame callbacks" driven by a timerfd at ~50 Hz;
 *   - disconnect detection (EPOLLHUP / read() == 0) and resource cleanup.
 *
 * Dynamically linked on purpose, like the real thing. */
#define _GNU_SOURCE
#include "test.h"
#include "sock.h"
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/timerfd.h>

#define WIDTH 64
#define HEIGHT 48
#define BUF_SIZE (WIDTH * HEIGHT * 4)
#define FRAMES 10
#define FRAME_MS 20

enum {  /* requests (client -> server) */
    REQ_ATTACH = 1,     /* args: width, height; carries the buffer fd */
    REQ_COMMIT,         /* args: -            */
    REQ_FRAME,          /* args: how many frame callbacks are wanted */
    REQ_SYNC,           /* args: cookie; answered by EV_SYNC_DONE (wl_display.sync) */
    /* events (server -> client) */
    EV_COMMITTED = 100, /* args: serial, checksum of the buffer */
    EV_FRAME,           /* args: frame number, server time in ms */
    EV_SYNC_DONE,       /* args: cookie */
    EV_ERROR,
};

struct msg {
    uint32_t opcode;
    uint32_t size;      /* whole message, like the Wayland wire format */
    uint32_t arg[2];
};

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint32_t checksum(const uint32_t *px, size_t count)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < count; i++)
        h = (h ^ px[i]) * 16777619u;
    return h;
}

static uint32_t pixel(int x, int y, uint32_t seed)
{
    return 0xff000000u | ((uint32_t)(x * 4) << 16) | ((uint32_t)(y * 5) << 8) | ((seed * 37 + (uint32_t)(x ^ y)) & 0xff);
}

/* ---------------------------------------------------------------- server ---- */
struct client {
    int fd;
    uint32_t *pixels;       /* the client's buffer, mapped here */
    int frames_left;
    uint32_t frame_no;
};

static int srv_send(struct client *c, uint32_t opcode, uint32_t a0, uint32_t a1)
{
    struct msg m = { opcode, sizeof m, { a0, a1 } };
    return send(c->fd, &m, sizeof m, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)sizeof m ? 0 : -1;
}

/* Exit status: 0 on a clean run, otherwise a small code naming what went wrong. */
static int server(int listener, const char *dir)
{
    struct epoll_event ev[8];
    struct client c = { -1, NULL, 0, 0 };
    uint32_t serial = 0;
    int commits = 0, disconnects = 0, running = 1;
    sigset_t mask;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    int timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    int sigfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (ep < 0 || timer < 0 || sigfd < 0)
        return 10;
    struct epoll_event e = { .events = EPOLLIN, .data.fd = listener };
    if (epoll_ctl(ep, EPOLL_CTL_ADD, listener, &e) != 0)
        return 11;
    e.data.fd = timer;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, timer, &e) != 0)
        return 11;
    e.data.fd = sigfd;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, sigfd, &e) != 0)
        return 11;

    while (running) {
        int n = epoll_wait(ep, ev, 8, 10000);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 12;                              /* idle for 10 s: something is stuck */
        for (int i = 0; i < n; i++) {
            int fd = ev[i].data.fd;
            if (fd == listener) {
                int nfd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (nfd < 0)
                    return 13;
                if (c.fd >= 0) {                    /* one client at a time in this miniature */
                    close(nfd);
                    continue;
                }
                struct ucred cred;
                socklen_t len = sizeof cred;
                if (getsockopt(nfd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 || cred.pid <= 0)
                    return 14;                      /* compositors identify clients this way */
                c = (struct client){ nfd, NULL, 0, 0 };
                e.events = EPOLLIN | EPOLLRDHUP;
                e.data.fd = nfd;
                if (epoll_ctl(ep, EPOLL_CTL_ADD, nfd, &e) != 0)
                    return 15;
            } else if (fd == timer) {
                uint64_t expirations;
                if (read(timer, &expirations, sizeof expirations) != 8)
                    continue;
                if (c.fd >= 0 && c.frames_left > 0) {
                    /* "Repaint": the compositor reads the client's pixels and, to show
                     * that the mapping is shared both ways, stamps the frame number
                     * into the last pixel before telling the client. */
                    if (c.pixels)
                        c.pixels[WIDTH * HEIGHT - 1] = 0xf0000000u | ++c.frame_no;
                    if (srv_send(&c, EV_FRAME, c.frame_no, (uint32_t)now_ms()) != 0)
                        return 16;
                    c.frames_left--;
                }
                if (c.fd < 0 || c.frames_left == 0) {
                    struct itimerspec off = { { 0, 0 }, { 0, 0 } };
                    timerfd_settime(timer, 0, &off, NULL);
                }
            } else if (fd == sigfd) {
                struct signalfd_siginfo si;
                if (read(sigfd, &si, sizeof si) == (ssize_t)sizeof si && si.ssi_signo == SIGTERM)
                    running = 0;
            } else if (fd == c.fd) {
                /* Drain every request that is queued, then come back to epoll. */
                for (;;) {
                    struct msg m;
                    int fds[4], nfds = 0, flags = 0;
                    ssize_t got = recv_fds(c.fd, &m, sizeof m, fds, 4, &nfds, &flags, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
                    if (got < 0 && errno == EAGAIN)
                        break;
                    if (got <= 0) {                 /* client went away */
                        epoll_ctl(ep, EPOLL_CTL_DEL, c.fd, NULL);
                        close(c.fd);
                        if (c.pixels)
                            munmap(c.pixels, BUF_SIZE);
                        c = (struct client){ -1, NULL, 0, 0 };
                        disconnects++;
                        break;
                    }
                    if (got != (ssize_t)sizeof m || m.size != sizeof m)
                        return 17;
                    switch (m.opcode) {
                    case REQ_ATTACH: {
                        struct stat st;
                        if (nfds != 1 || m.arg[0] != WIDTH || m.arg[1] != HEIGHT)
                            return 18;
                        if (fcntl(fds[0], F_GETFD) != FD_CLOEXEC)
                            return 19;
                        /* Like wl_shm: check the size before trusting the client. */
                        if (fstat(fds[0], &st) != 0 || st.st_size < BUF_SIZE)
                            return 20;
                        if (c.pixels)
                            munmap(c.pixels, BUF_SIZE);
                        c.pixels = mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
                        close(fds[0]);              /* the mapping keeps the memory alive */
                        if (c.pixels == MAP_FAILED)
                            return 21;
                        break;
                    }
                    case REQ_COMMIT:
                        if (!c.pixels)
                            return 22;
                        commits++;
                        if (srv_send(&c, EV_COMMITTED, ++serial, checksum(c.pixels, WIDTH * HEIGHT)) != 0)
                            return 23;
                        break;
                    case REQ_FRAME: {
                        struct itimerspec t = { { 0, FRAME_MS * 1000000L }, { 0, FRAME_MS * 1000000L } };
                        c.frames_left = (int)m.arg[0];
                        c.frame_no = 0;
                        if (timerfd_settime(timer, 0, &t, NULL) != 0)
                            return 24;
                        break;
                    }
                    case REQ_SYNC:
                        if (srv_send(&c, EV_SYNC_DONE, m.arg[0], 0) != 0)
                            return 25;
                        break;
                    default:
                        srv_send(&c, EV_ERROR, m.opcode, 0);
                        break;
                    }
                }
            }
        }
    }
    /* Shutdown: remove the socket and the lock file, like wl_display_destroy. */
    char path[160];
    snprintf(path, sizeof path, "%s/wayland-0", dir);
    unlink(path);
    snprintf(path, sizeof path, "%s/wayland-0.lock", dir);
    unlink(path);
    close(listener), close(timer), close(sigfd), close(ep);
    if (commits != 3)
        return 30;
    if (disconnects < 2)
        return 31;
    return 0;
}

/* ---------------------------------------------------------------- client ---- */
static int cl_send(int fd, uint32_t opcode, uint32_t a0, uint32_t a1, int pass_fd)
{
    struct msg m = { opcode, sizeof m, { a0, a1 } };
    return send_fds(fd, &m, sizeof m, &pass_fd, pass_fd >= 0 ? 1 : 0) == (ssize_t)sizeof m ? 0 : -1;
}

/* Wait (poll) for the next event; returns 0 and fills *m, or -1 on timeout/EOF. */
static int cl_event(int fd, struct msg *m)
{
    struct pollfd p = { fd, POLLIN, 0 };
    int r;
    while ((r = poll(&p, 1, 5000)) == -1 && errno == EINTR)
        ;
    if (r != 1)
        return -1;
    return read_all(fd, m, sizeof *m) == (ssize_t)sizeof *m && m->size == sizeof *m ? 0 : -1;
}

static void draw(uint32_t *px, uint32_t seed)
{
    for (int y = 0; y < HEIGHT; y++)
        for (int x = 0; x < WIDTH; x++)
            px[y * WIDTH + x] = pixel(x, y, seed);
}

static void run_client(const char *dir, int first)
{
    char path[160];
    struct msg m;

    /* wl_display_connect: $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY */
    snprintf(path, sizeof path, "%s/%s", getenv("XDG_RUNTIME_DIR"), getenv("WAYLAND_DISPLAY"));
    CHECK(strncmp(path, dir, strlen(dir)) == 0);
    int fd = unix_connect(SOCK_STREAM | SOCK_CLOEXEC, path);
    REQUIRE(fd >= 0);

    /* Round trip before anything else (wl_display_roundtrip). */
    CHECK(cl_send(fd, REQ_SYNC, 0xabc00 + (uint32_t)first, 0, -1) == 0);
    CHECK(cl_event(fd, &m) == 0 && m.opcode == EV_SYNC_DONE && m.arg[0] == 0xabc00 + (uint32_t)first);

    /* wl_shm pool: anonymous shared memory, sized with ftruncate, mapped, passed. */
    int mfd = memfd_create("wl_shm-pool", MFD_CLOEXEC);
    REQUIRE(mfd >= 0 && ftruncate(mfd, BUF_SIZE) == 0);
    uint32_t *px = mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    REQUIRE(px != MAP_FAILED);
    CHECK(cl_send(fd, REQ_ATTACH, WIDTH, HEIGHT, mfd) == 0);
    close(mfd);                                     /* both sides now rely on their mappings */

    /* Draw + commit; the server must have seen exactly these pixels. */
    uint32_t last_serial = 0;
    int commits = first ? 2 : 1;
    for (int k = 0; k < commits; k++) {
        draw(px, (uint32_t)(first * 10 + k));
        CHECK(cl_send(fd, REQ_COMMIT, 0, 0, -1) == 0);
        CHECK(cl_event(fd, &m) == 0 && m.opcode == EV_COMMITTED);
        CHECK(m.arg[1] == checksum(px, WIDTH * HEIGHT));
        CHECK(m.arg[0] > last_serial);              /* serials only go up */
        last_serial = m.arg[0];
    }

    if (first) {
        /* Frame callbacks at ~50 Hz. */
        uint32_t prev_time = 0;
        int ok = 1;
        long long t0 = now_ms();
        CHECK(cl_send(fd, REQ_FRAME, FRAMES, 0, -1) == 0);
        for (uint32_t f = 1; f <= FRAMES; f++) {
            if (cl_event(fd, &m) != 0 || m.opcode != EV_FRAME || m.arg[0] != f) {
                ok = 0;
                break;
            }
            ok &= f == 1 || m.arg[1] >= prev_time;  /* server timestamps are monotonic */
            prev_time = m.arg[1];
            /* The server stamped the frame number into our buffer before notifying. */
            ok &= (px[WIDTH * HEIGHT - 1] & 0x0fffffffu) >= f;
        }
        long long dt = now_ms() - t0;
        CHECK(ok);
        /* 10 frames x 20 ms = 200 ms nominal; allow tick granularity and a slow machine. */
        CHECK(dt >= (FRAMES - 2) * FRAME_MS && dt < 10000);
        if (dt < (FRAMES - 2) * FRAME_MS || dt >= 10000)
            printf("t_wayland_ipc: %d frame callbacks took %lld ms\n", FRAMES, dt);
        CHECK(px[WIDTH * HEIGHT - 1] == (0xf0000000u | FRAMES));
        /* No more callbacks once the requested number has been delivered. */
        struct pollfd p = { fd, POLLIN, 0 };
        CHECK(poll(&p, 1, 3 * FRAME_MS) == 0);
        /* An unknown request gets a protocol error event, not a hang-up. */
        CHECK(cl_send(fd, 77, 0, 0, -1) == 0);
        CHECK(cl_event(fd, &m) == 0 && m.opcode == EV_ERROR && m.arg[0] == 77);
    }
    munmap(px, BUF_SIZE);
    close(fd);                                      /* wl_display_disconnect */
}

int main(void)
{
    TEST_INIT("t_wayland_ipc");
    char dir[64], path[160], lock[160];
    struct stat st;

    /* XDG_RUNTIME_DIR: private directory, mode 0700. */
    snprintf(dir, sizeof dir, "/tmp/t_wl.%d", (int)getpid());
    REQUIRE(mkdir(dir, 0700) == 0);
    setenv("XDG_RUNTIME_DIR", dir, 1);
    setenv("WAYLAND_DISPLAY", "wayland-0", 1);
    snprintf(path, sizeof path, "%s/wayland-0", dir);
    snprintf(lock, sizeof lock, "%s/wayland-0.lock", dir);

    /* wl_display_add_socket_auto: lock file first, then bind + listen. */
    int lock_fd = open(lock, O_CREAT | O_CLOEXEC | O_RDWR, 0660);
    REQUIRE(lock_fd >= 0);
    int listener = unix_listen(SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, path, 128);
    REQUIRE(listener >= 0);
    CHECK(stat(path, &st) == 0 && S_ISSOCK(st.st_mode));

    pid_t srv = fork();
    REQUIRE(srv >= 0);
    if (srv == 0)
        _exit(server(listener, dir));
    close(listener);
    close(lock_fd);

    /* Two clients one after the other: the server must notice the first one
     * leaving, release its buffer and serve the next. */
    for (int i = 0; i < 2; i++) {
        pid_t cl = fork();
        REQUIRE(cl >= 0);
        if (cl == 0) {
            run_client(dir, i == 0);
            _exit(t_failures ? 1 : 0);
        }
        CHECK_CHILD_EXIT(cl, 0);
    }

    /* A last round trip of our own: it can only succeed once the server has
     * noticed the previous client leaving (it serves one client at a time and
     * hangs up on anybody else), so retry until it does. */
    int synced = 0;
    for (int tries = 0; tries < 200 && !synced; tries++) {
        struct msg m;
        int fd = unix_connect(SOCK_STREAM, path);
        if (fd >= 0) {
            synced = cl_send(fd, REQ_SYNC, 4242, 0, -1) == 0 && cl_event(fd, &m) == 0 &&
                     m.opcode == EV_SYNC_DONE && m.arg[0] == 4242;
            close(fd);
        }
        if (!synced)
            sleep_ms(10);
    }
    CHECK(synced);

    /* Ask the compositor to quit and check that it cleaned up after itself. */
    CHECK(kill(srv, SIGTERM) == 0);
    int status = wait_for(srv);
    CHECK(exited_with(status, 0));
    if (!exited_with(status, 0))
        printf("t_wayland_ipc: server ended with wait status %#x (exit code %d)\n", status,
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    CHECK(stat(path, &st) == -1 && stat(lock, &st) == -1);
    unlink(path);
    unlink(lock);
    CHECK(rmdir(dir) == 0);
    TEST_DONE();
}
