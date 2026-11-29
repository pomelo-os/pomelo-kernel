/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* fcntl record locks (F_GETLK/F_SETLK/F_SETLKW, F_OFD_*): granted, not tracked; sqlite needs them to open a database. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>

int main(void)
{
    TEST_INIT("t_fcntl_lock");
    int fd = open("/tmp/t_fcntl_lock.dat", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };
    CHECK(fcntl(fd, F_SETLK, &fl) == 0);
    CHECK(fcntl(fd, F_SETLKW, &fl) == 0);
    fl.l_type = F_WRLCK;
    fl.l_pid = 77;
    CHECK(fcntl(fd, F_GETLK, &fl) == 0);
    CHECK(fl.l_type == F_UNLCK);
    fl.l_type = F_UNLCK;
    CHECK(fcntl(fd, F_SETLK, &fl) == 0);
    struct flock o = { .l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 100, .l_len = 10 };
    CHECK(fcntl(fd, F_OFD_SETLK, &o) == 0);
    CHECK(fcntl(fd, F_OFD_GETLK, &o) == 0);
    o.l_type = 9;
    CHECK(fcntl(fd, F_SETLK, &o) == -1 && errno == EINVAL);
    CHECK(fcntl(-1, F_SETLK, &fl) == -1 && errno == EBADF);
    /* pwrite/pread of more than one internal 64 KiB step must complete (mke2fs treats a short pwrite as an I/O error) */
    static char big[300000], back[300000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (char)(i * 7 + 1);
    CHECK(pwrite(fd, big, sizeof big, 4096) == (ssize_t)sizeof big);
    CHECK(pread(fd, back, sizeof back, 4096) == (ssize_t)sizeof back);
    CHECK(memcmp(big, back, sizeof big) == 0);
    /* several MiB in one pwrite (e2fsprogs zeroing a journal) */
    {
        size_t n = 5u << 20;
        char *m = malloc(n);
        CHECK(m != NULL);
        if (m) {
            memset(m, 0x5a, n);
            CHECK(pwrite(fd, m, n, 0) == (ssize_t)n);
            free(m);
        }
    }
    close(fd);
    unlink("/tmp/t_fcntl_lock.dat");
    TEST_DONE();
}
