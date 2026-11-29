/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* AF_UNIX helpers shared by the socket tests. Include after test.h. */
#ifndef POMELO_SOCK_H
#define POMELO_SOCK_H

#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>

/* Fill a sockaddr_un. A name starting with '@' means the abstract namespace
 * (leading NUL, length-delimited, no trailing NUL). Returns the address length. */
static inline socklen_t unix_addr(struct sockaddr_un *sa, const char *name)
{
    size_t n = strlen(name);
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    memcpy(sa->sun_path, name, n);
    if (name[0] == '@') {
        sa->sun_path[0] = 0;
        return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n);
    }
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
}

/* Listening socket of the given type on `name`; -1 on error. */
static inline int unix_listen(int type, const char *name, int backlog)
{
    struct sockaddr_un sa;
    socklen_t len = unix_addr(&sa, name);
    int fd = socket(AF_UNIX, type, 0);
    if (fd < 0)
        return -1;
    if (bind(fd, (struct sockaddr *)&sa, len) != 0 || listen(fd, backlog) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static inline int unix_connect(int type, const char *name)
{
    struct sockaddr_un sa;
    socklen_t len = unix_addr(&sa, name);
    int fd = socket(AF_UNIX, type, 0);
    if (fd < 0)
        return -1;
    int r;
    while ((r = connect(fd, (struct sockaddr *)&sa, len)) == -1 && errno == EINTR)
        ;
    if (r != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

#define MAX_PASS_FDS 32

/* sendmsg() of `len` data bytes plus `nfds` descriptors in one SCM_RIGHTS message. */
static inline ssize_t send_fds(int sock, const void *data, size_t len, const int *fds, int nfds)
{
    union {
        char buf[CMSG_SPACE(sizeof(int) * MAX_PASS_FDS)];
        struct cmsghdr align;
    } u;
    struct iovec iov = { (void *)data, len };
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    memset(&u, 0, sizeof u);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (nfds > 0) {
        msg.msg_control = u.buf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)nfds);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)nfds);
        memcpy(CMSG_DATA(c), fds, sizeof(int) * (size_t)nfds);
    }
    ssize_t n;
    while ((n = sendmsg(sock, &msg, MSG_NOSIGNAL)) == -1 && errno == EINTR)
        ;
    return n;
}

/* recvmsg() with room for `maxfds` descriptors. Stores what arrived in fds[],
 * the count in *nfds and the message flags in *flags (if not NULL). */
static inline ssize_t recv_fds(int sock, void *data, size_t len, int *fds, int maxfds, int *nfds,
                               int *flags, int recv_flags)
{
    union {
        char buf[CMSG_SPACE(sizeof(int) * MAX_PASS_FDS)];
        struct cmsghdr align;
    } u;
    struct iovec iov = { data, len };
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = maxfds > 0 ? CMSG_SPACE(sizeof(int) * (size_t)maxfds) : 0;
    *nfds = 0;
    ssize_t n;
    while ((n = recvmsg(sock, &msg, recv_flags)) == -1 && errno == EINTR)
        ;
    if (n < 0)
        return n;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
        int count = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for (int i = 0; i < count && *nfds < maxfds; i++)
            memcpy(&fds[(*nfds)++], CMSG_DATA(c) + sizeof(int) * (size_t)i, sizeof(int));
    }
    if (flags)
        *flags = msg.msg_flags;
    return n;
}

#endif
