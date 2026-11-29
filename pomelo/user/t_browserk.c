/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Kernel pieces a WebKitGTK browser needs (found while running the Pomelo browser): sendmmsg/recvmmsg, IP_RECVERR (glibc's
 * resolver), symlinks into /proc, fcntl record locks (SQLite), and the sched_* policy calls. */
#define _GNU_SOURCE
#include "test.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>

static void test_mmsg(void)
{
    int sv[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    char a[] = "one", b[] = "second";
    struct iovec iov[2] = {{a, 3}, {b, 6}};
    struct mmsghdr out[2];
    memset(out, 0, sizeof out);
    out[0].msg_hdr.msg_iov = &iov[0]; out[0].msg_hdr.msg_iovlen = 1;
    out[1].msg_hdr.msg_iov = &iov[1]; out[1].msg_hdr.msg_iovlen = 1;
    CHECK(sendmmsg(sv[0], out, 2, 0) == 2);
    CHECK(out[0].msg_len == 3 && out[1].msg_len == 6);
    char r1[16] = "", r2[16] = "";
    struct iovec riov[2] = {{r1, sizeof r1}, {r2, sizeof r2}};
    struct mmsghdr in[2];
    memset(in, 0, sizeof in);
    in[0].msg_hdr.msg_iov = &riov[0]; in[0].msg_hdr.msg_iovlen = 1;
    in[1].msg_hdr.msg_iov = &riov[1]; in[1].msg_hdr.msg_iovlen = 1;
    int n = recvmmsg(sv[1], in, 2, MSG_WAITFORONE, NULL);
    CHECK(n == 2);
    CHECK(in[0].msg_len == 3 && !strcmp(r1, "one"));
    CHECK(in[1].msg_len == 6 && !strcmp(r2, "second"));
    /* nothing left: with MSG_DONTWAIT the first receive fails */
    CHECK(recvmmsg(sv[1], in, 2, MSG_DONTWAIT, NULL) < 0 && errno == EAGAIN);
    close(sv[0]); close(sv[1]);
}

static void test_udp_recverr(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(s >= 0);
    int on = 1;
    CHECK(setsockopt(s, SOL_IP, IP_RECVERR, &on, sizeof on) == 0);
    /* the resolver pattern: UDP to loopback with sendmmsg */
    int r = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    REQUIRE(bind(r, (void *)&a, sizeof a) == 0);
    socklen_t al = sizeof a;
    REQUIRE(getsockname(r, (void *)&a, &al) == 0);
    REQUIRE(connect(s, (void *)&a, sizeof a) == 0);
    char q1[] = "A?", q2[] = "AAAA?";
    struct iovec iov[2] = {{q1, 2}, {q2, 5}};
    struct mmsghdr m[2];
    memset(m, 0, sizeof m);
    m[0].msg_hdr.msg_iov = &iov[0]; m[0].msg_hdr.msg_iovlen = 1;
    m[1].msg_hdr.msg_iov = &iov[1]; m[1].msg_hdr.msg_iovlen = 1;
    CHECK(sendmmsg(s, m, 2, MSG_NOSIGNAL) == 2);
    char buf[16];
    CHECK(recv(r, buf, sizeof buf, 0) == 2);
    CHECK(recv(r, buf, sizeof buf, 0) == 5);
    close(s); close(r);
}

static void test_proc_symlink(void)
{
    unlink("/tmp/t_browserk.link");
    REQUIRE(symlink("/proc/net/route", "/tmp/t_browserk.link") == 0);
    struct stat st;
    CHECK(stat("/tmp/t_browserk.link", &st) == 0);
    int fd = open("/tmp/t_browserk.link", O_RDONLY);
    CHECK(fd >= 0);
    char buf[64] = "";
    CHECK(fd >= 0 && read(fd, buf, sizeof buf - 1) > 0 && !strncmp(buf, "Iface", 5));
    if (fd >= 0) close(fd);
    CHECK(lstat("/tmp/t_browserk.link", &st) == 0 && S_ISLNK(st.st_mode));
    unlink("/tmp/t_browserk.link");
}

static void test_record_locks(void)
{
    int fd = open("/tmp/t_browserk.lock", O_RDWR | O_CREAT | O_TRUNC, 0600);
    REQUIRE(fd >= 0);
    struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
    CHECK(fcntl(fd, F_SETLK, &fl) == 0);
    CHECK(fcntl(fd, F_SETLKW, &fl) == 0);
    fl.l_type = F_WRLCK;
    CHECK(fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type == F_UNLCK);
    fl.l_type = F_UNLCK;
    CHECK(fcntl(fd, F_SETLK, &fl) == 0);
    fl.l_type = 7;
    CHECK(fcntl(fd, F_SETLK, &fl) < 0 && errno == EINVAL);
    close(fd);
    unlink("/tmp/t_browserk.lock");
}

static void test_sched(void)
{
    struct sched_param sp = {.sched_priority = 5};
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    CHECK(sched_getparam(0, &sp) == 0 && sp.sched_priority == 0);
    sp.sched_priority = 0;
    CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == 0);
    CHECK(sched_get_priority_max(SCHED_FIFO) == 99 && sched_get_priority_min(SCHED_FIFO) == 1);
    CHECK(sched_get_priority_max(SCHED_OTHER) == 0 && sched_get_priority_min(SCHED_OTHER) == 0);
    sp.sched_priority = 10;
    CHECK(sched_setscheduler(0, SCHED_FIFO, &sp) < 0);
}

int main(void)
{
    TEST_INIT("t_browserk");
    test_mmsg();
    test_udp_recverr();
    test_proc_symlink();
    test_record_locks();
    test_sched();
    TEST_DONE();
}
