/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Network test.  Always: loopback UDP and TCP, non-blocking connect, refused
 * connections, poll/epoll, options.  With net.host=<port> on the kernel command
 * line and QEMU user-mode networking: DHCP, a TCP conversation with a server on
 * the host (10.0.2.2:<port>) in both directions, a UDP exchange, and a server
 * port the host connects to (net.fwd=<port>).  tools/net-test.py runs it. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(c) do { int ok_ = !!(c); int e_ = errno; if (!ok_) { printf("t_net: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, e_, strerror(e_)); failures++; } } while (0)

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

static unsigned char pat(size_t i, unsigned seed) { return (unsigned char)((i * 131 + seed * 7 + (i >> 8)) & 0xff); }

static struct sockaddr_in addr_of(const char *ip, int port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static int write_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static ssize_t read_full(int fd, void *buf, size_t n)
{
    char *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static void msleep(int ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

/* ---- loopback ---------------------------------------------------------- */

static void test_udp_loopback(void)
{
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(a >= 0 && b >= 0);
    struct sockaddr_in sa = addr_of("127.0.0.1", 5000), sb = addr_of("127.0.0.1", 0), from;
    socklen_t fl = sizeof from;
    CHECK(bind(a, (void *)&sa, sizeof sa) == 0);
    CHECK(bind(b, (void *)&sb, sizeof sb) == 0);
    socklen_t sl = sizeof sb;
    CHECK(getsockname(b, (void *)&sb, &sl) == 0 && ntohs(sb.sin_port) >= 1024);
    CHECK(bind(b, (void *)&sa, sizeof sa) != 0);                           /* already bound */
    struct sockaddr_in dup = addr_of("127.0.0.1", 5000);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(bind(c, (void *)&dup, sizeof dup) != 0 && errno == EADDRINUSE);
    close(c);
    CHECK(sendto(b, "ping", 4, 0, (void *)&sa, sizeof sa) == 4);
    char buf[128];
    CHECK(recvfrom(a, buf, sizeof buf, 0, (void *)&from, &fl) == 4 && !memcmp(buf, "ping", 4));
    CHECK(from.sin_port == sb.sin_port && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    CHECK(sendto(a, "pong!", 5, 0, (void *)&from, fl) == 5);
    CHECK(recv(b, buf, sizeof buf, 0) == 5 && !memcmp(buf, "pong!", 5));
    /* non-blocking receive with nothing queued */
    int fl2 = fcntl(a, F_GETFL);
    fcntl(a, F_SETFL, fl2 | O_NONBLOCK);
    CHECK(recv(a, buf, sizeof buf, 0) < 0 && errno == EAGAIN);
    fcntl(a, F_SETFL, fl2);
    /* connected UDP: only the peer is heard */
    CHECK(connect(b, (void *)&sa, sizeof sa) == 0);
    CHECK(send(b, "x", 1, 0) == 1 && recv(a, buf, sizeof buf, 0) == 1);
    /* a datagram bigger than the buffer is cut (MSG_TRUNC reports the real size) */
    unsigned char big[3000];
    memset(big, 0x42, sizeof big);
    CHECK(sendto(b, big, sizeof big, 0, (void *)&sa, sizeof sa) == (ssize_t)sizeof big);
    CHECK(recv(a, buf, 100, MSG_TRUNC) == (ssize_t)sizeof big);
    /* receive timeout */
    struct timeval tv = { 0, 200000 };
    CHECK(setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(recv(a, buf, sizeof buf, 0) < 0 && errno == EAGAIN);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK(ms >= 150 && ms < 1000);
    close(a);
    close(b);
}

#define BULK (1 << 20)

static void test_tcp_loopback(void)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    CHECK(setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    struct sockaddr_in sa = addr_of("127.0.0.1", 6000);
    CHECK(bind(ls, (void *)&sa, sizeof sa) == 0 && listen(ls, 8) == 0);
    int acc = 0;
    socklen_t al = sizeof acc;
    CHECK(getsockopt(ls, SOL_SOCKET, SO_ACCEPTCONN, &acc, &al) == 0 && acc == 1);
    pid_t child = fork();
    if (child == 0) {
        /* server: echo everything back, then say goodbye after the client's FIN */
        struct sockaddr_in peer;
        socklen_t pl = sizeof peer;
        int c = accept(ls, (void *)&peer, &pl);
        if (c < 0 || peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
            _exit(2);
        static unsigned char buf[65536];
        ssize_t n;
        while ((n = read(c, buf, sizeof buf)) > 0)
            if (write_all(c, buf, (size_t)n))
                _exit(3);
        write_all(c, "bye", 3);
        close(c);
        _exit(0);
    }
    close(ls);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&sa, sizeof sa) == 0);
    struct sockaddr_in me, peer;
    socklen_t l1 = sizeof me, l2 = sizeof peer;
    CHECK(getsockname(c, (void *)&me, &l1) == 0 && me.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(me.sin_port) >= 1024);
    CHECK(getpeername(c, (void *)&peer, &l2) == 0 && ntohs(peer.sin_port) == 6000);
    CHECK(setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    /* send BULK bytes while reading the echo (the two directions must not deadlock) */
    static unsigned char out[BULK], in[BULK];
    for (size_t i = 0; i < BULK; i++)
        out[i] = pat(i, 1);
    pid_t writer = fork();
    if (writer == 0) {
        _exit(write_all(c, out, BULK) == 0 ? 0 : 1);
    }
    CHECK(read_full(c, in, BULK) == BULK && !memcmp(in, out, BULK));
    int st;
    waitpid(writer, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(shutdown(c, SHUT_WR) == 0);
    char bye[8] = { 0 };
    CHECK(read_full(c, bye, sizeof bye) == 3 && !memcmp(bye, "bye", 3));
    CHECK(read(c, bye, 1) == 0);                                            /* end of stream */
    close(c);
    waitpid(child, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void test_refused_and_nonblocking(void)
{
    struct sockaddr_in nowhere = addr_of("127.0.0.1", 6999);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&nowhere, sizeof nowhere) < 0 && errno == ECONNREFUSED);
    close(c);
    /* non-blocking connect: EINPROGRESS, then writable, then SO_ERROR says how it went */
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = addr_of("127.0.0.1", 6100);
    CHECK(bind(ls, (void *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int r = connect(c, (void *)&sa, sizeof sa);
    CHECK(r == 0 || (r < 0 && errno == EINPROGRESS));
    struct pollfd p = { c, POLLOUT, 0 };
    CHECK(poll(&p, 1, 3000) == 1 && (p.revents & POLLOUT));
    int err = -1;
    socklen_t el = sizeof err;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0);
    /* the listener reports a pending connection, accept4 sets flags */
    struct pollfd lp = { ls, POLLIN, 0 };
    CHECK(poll(&lp, 1, 3000) == 1 && (lp.revents & POLLIN));
    int a = accept4(ls, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(a >= 0 && (fcntl(a, F_GETFL) & O_NONBLOCK) && (fcntl(a, F_GETFD) & FD_CLOEXEC));
    char buf[16];
    CHECK(read(a, buf, sizeof buf) < 0 && errno == EAGAIN);                 /* nothing yet */
    int ls_nb = fcntl(ls, F_GETFL);
    fcntl(ls, F_SETFL, ls_nb | O_NONBLOCK);
    CHECK(accept(ls, NULL, NULL) < 0 && errno == EAGAIN);
    /* epoll and select see data */
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN | EPOLLRDHUP, .data.fd = a };
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, a, &ev) == 0);
    CHECK(write_all(c, "hello", 5) == 0);
    struct epoll_event got;
    CHECK(epoll_wait(ep, &got, 1, 3000) == 1 && got.data.fd == a && (got.events & EPOLLIN));
    CHECK(read(a, buf, sizeof buf) == 5 && !memcmp(buf, "hello", 5));
    int pending = -1;
    CHECK(write_all(c, "abcdef", 6) == 0);
    msleep(50);
    CHECK(ioctl(a, FIONREAD, &pending) == 0 && pending == 6);
    fd_set rs;
    FD_ZERO(&rs);
    FD_SET(a, &rs);
    struct timeval tv = { 2, 0 };
    CHECK(select(a + 1, &rs, NULL, NULL, &tv) == 1 && FD_ISSET(a, &rs));
    /* closing one end: the other sees end-of-stream and POLLRDHUP */
    close(c);
    CHECK(epoll_wait(ep, &got, 1, 3000) == 1 && (got.events & (EPOLLRDHUP | EPOLLIN)));
    CHECK(read(a, buf, 3) == 3 && read(a, buf, sizeof buf) == 3 && read(a, buf, sizeof buf) == 0);
    close(ep);
    close(a);
    close(ls);
    /* an address that is not ours */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in alien = addr_of("8.8.8.8", 9000);
    CHECK(bind(s, (void *)&alien, sizeof alien) < 0 && errno == EADDRNOTAVAIL);
    close(s);
    /* AF_INET6 exists now (t_net6); a family nobody implements still fails */
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(s6 >= 0);
    if (s6 >= 0)
        close(s6);
    CHECK(socket(AF_APPLETALK, SOCK_STREAM, 0) < 0 && errno == EAFNOSUPPORT);
}

/* ---- timers (what ping and many network programs rely on) ----------------- */

static volatile int alarms;
static void on_alarm(int sig) { (void)sig; alarms++; }

static void test_timers(void)
{
    struct sigaction sa = { .sa_handler = on_alarm };
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval it = { { 0, 50000 }, { 0, 50000 } };
    CHECK(setitimer(ITIMER_REAL, &it, NULL) == 0);
    for (int i = 0; i < 100 && alarms < 4; i++)
        msleep(20);
    CHECK(alarms >= 4);
    struct itimerval off = { { 0, 0 }, { 0, 0 } }, was;
    CHECK(setitimer(ITIMER_REAL, &off, &was) == 0 && was.it_interval.tv_usec == 50000);
    int n = alarms;
    msleep(150);
    CHECK(alarms == n);                                                     /* stopped */
    CHECK(alarm(7) == 0);
    unsigned left = alarm(0);
    CHECK(left >= 6 && left <= 7);
}

/* ---- the host ------------------------------------------------------------ */

static int wait_for_address(void)
{
    for (int i = 0; i < 200; i++) {
        FILE *f = fopen("/proc/net/route", "r");
        int lines = 0;
        char l[256];
        while (f && fgets(l, sizeof l, f))
            lines++;
        if (f)
            fclose(f);
        if (lines > 1)
            return 0;
        msleep(50);
    }
    return -1;
}

static void test_host(int host_port, int fwd_port)
{
    CHECK(wait_for_address() == 0);
    printf("t_net: network is configured\n");
    FILE *f = fopen("/proc/net/resolv.conf", "r");
    char l[128] = "";
    if (f) {
        if (!fgets(l, sizeof l, f))
            l[0] = 0;
        fclose(f);
    }
    CHECK(strncmp(l, "nameserver ", 11) == 0);
    /* TCP to the host */
    /* a non-blocking connect over the NIC: poll() must be woken when the handshake completes (it used to sleep until its own
     * timeout, because only threads inside a socket call were woken by network events) */
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in h = addr_of("10.0.2.2", host_port);
    struct timespec ta, tb;
    clock_gettime(CLOCK_MONOTONIC, &ta);
    int cr = connect(c, (void *)&h, sizeof h);
    CHECK(cr == 0 || (cr < 0 && errno == EINPROGRESS));
    struct pollfd cp = { c, POLLOUT, 0 };
    CHECK(poll(&cp, 1, 4000) == 1 && (cp.revents & POLLOUT));
    clock_gettime(CLOCK_MONOTONIC, &tb);
    long connect_us = (tb.tv_sec - ta.tv_sec) * 1000000L + (tb.tv_nsec - ta.tv_nsec) / 1000;
    int soerr = -1;
    socklen_t sel = sizeof soerr;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, &soerr, &sel) == 0 && soerr == 0);
    CHECK(connect_us < 1500000);
    fcntl(c, F_SETFL, fcntl(c, F_GETFL) & ~O_NONBLOCK);
    printf("t_net: TIME connect_us=%ld\n", connect_us);
    char greeting[16] = { 0 };
    CHECK(read_full(c, greeting, 8) == 8 && !memcmp(greeting, "HOSTHELO", 8));
    CHECK(write_all(c, "POMELO!!", 8) == 0);
    /* 4 MiB from the host: the host sends a pattern, we hash it */
    uint64_t hsh = 0xcbf29ce484222325ULL;
    size_t total = 0;
    static unsigned char buf[65536];
    uint32_t want_len = 0;
    CHECK(read_full(c, &want_len, 4) == 4);
    clock_gettime(CLOCK_MONOTONIC, &ta);
    while (total < want_len) {
        ssize_t n = read(c, buf, sizeof buf);
        if (n <= 0)
            break;
        hsh = fnv(hsh, buf, (size_t)n);
        total += (size_t)n;
    }
    clock_gettime(CLOCK_MONOTONIC, &tb);
    printf("t_net: TIME recv4MiB_ms=%ld\n", (tb.tv_sec - ta.tv_sec) * 1000L + (tb.tv_nsec - ta.tv_nsec) / 1000000);
    printf("RECV %zu %016llx\n", total, (unsigned long long)hsh);
    CHECK(total == want_len);
    /* and 4 MiB to the host */
    hsh = 0xcbf29ce484222325ULL;
    for (size_t at = 0; at < 4u << 20; at += sizeof buf) {
        for (size_t i = 0; i < sizeof buf; i++)
            buf[i] = pat(at + i, 9);
        hsh = fnv(hsh, buf, sizeof buf);
        CHECK(write_all(c, buf, sizeof buf) == 0);
    }
    printf("SENT %u %016llx\n", 4u << 20, (unsigned long long)hsh);
    shutdown(c, SHUT_WR);
    char tail[16] = { 0 };
    CHECK(read_full(c, tail, 4) == 4 && !memcmp(tail, "DONE", 4));
    close(c);
    /* UDP to the host and back */
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in uh = addr_of("10.0.2.2", host_port + 1);
    CHECK(sendto(u, "udp-from-pomelo", 15, 0, (void *)&uh, sizeof uh) == 15);
    struct timeval tv = { 5, 0 };
    setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char ub[64];
    ssize_t un = recv(u, ub, sizeof ub, 0);
    CHECK(un == 14 && !memcmp(ub, "udp-from-host!", 14));
    close(u);
    /* the host connects to us (QEMU forwards its port to ours) */
    if (fwd_port) {
        int ls = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons((uint16_t)fwd_port) };
        CHECK(bind(ls, (void *)&any, sizeof any) == 0 && listen(ls, 4) == 0);
        printf("LISTENING %d\n", fwd_port);
        fflush(stdout);
        int a = accept(ls, NULL, NULL);
        CHECK(a >= 0);
        char q[32] = { 0 };
        CHECK(read_full(a, q, 6) == 6 && !memcmp(q, "knock!", 6));
        CHECK(write_all(a, "who's there", 11) == 0);
        close(a);
        close(ls);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    char cmdline[2048] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    int host_port = 0, fwd_port = 0;
    char *p;
    if ((p = strstr(cmdline, "net.host=")))
        host_port = atoi(p + 9);
    if ((p = strstr(cmdline, "net.fwd=")))
        fwd_port = atoi(p + 8);
    printf("t_net: udp\n");
    test_udp_loopback();
    printf("t_net: tcp\n");
    test_tcp_loopback();
    printf("t_net: refused/nonblocking\n");
    test_refused_and_nonblocking();
    test_timers();
    if (host_port)
        test_host(host_port, fwd_port);
    printf(failures ? "t_net: %d check(s) failed\n" : "t_net: ok\n", failures);
    return failures != 0;
}
