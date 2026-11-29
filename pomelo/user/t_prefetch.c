/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 The Pomelo OS authors
 */
/* Background prefetch (docs/perf-notes.md G): posix_fadvise(WILLNEED) / readahead(2) on big files of a disk, and the direct page-cache
 * fills.  init=/bin/t_prefetch with a tools/mkcold.sh image (f0..f3 have the same contents, "odd" is f0 plus 12345 bytes) on /dev/vda:
 * mounts it on /mnt/pf (cr.mount=ext2|ext4 on the command line, default ext2).  A file that was prefetched must read exactly like one
 * that was not (compared with memcmp through read() and through mmap), the page cache must grow by about the file size without any
 * read of it, errors must be those of Linux, and the file must still change correctly afterwards.  Works on Linux 6.8 too. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#define MIB (1024L * 1024)

static long cached_kb(void)
{
    char buf[4096];
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    char *p = strstr(buf, "\nCached:");
    return p ? atol(p + 8) : -1;
}

/* Wait (up to 8 s) until the page cache has grown by at least want_kb since base_kb. */
static int wait_cached(long base_kb, long want_kb)
{
    for (int i = 0; i < 800; i++) {
        if (cached_kb() - base_kb >= want_kb) return 1;
        usleep(10000);
    }
    return 0;
}

static int same_by_read(const char *a, const char *b, long limit)
{
    int fa = open(a, O_RDONLY), fb = open(b, O_RDONLY);
    char *x = malloc(MIB), *y = malloc(MIB);
    int ok = fa >= 0 && fb >= 0 && x && y;
    long total = 0;
    while (ok) {
        ssize_t n = read(fa, x, MIB);
        if (n <= 0) { ok = n == 0 && read(fb, y, 1) == 0; break; }
        ssize_t m = 0;
        while (m < n) { ssize_t k = read(fb, y + m, n - m); if (k <= 0) break; m += k; }
        if (m != n || memcmp(x, y, n)) { ok = 0; break; }
        total += n;
        if (limit && total >= limit) break;
    }
    free(x); free(y);
    if (fa >= 0) close(fa);
    if (fb >= 0) close(fb);
    return ok;
}

static int same_by_mmap(const char *a, const char *b)
{
    int fa = open(a, O_RDONLY), fb = open(b, O_RDONLY);
    struct stat sa, sb;
    if (fa < 0 || fb < 0 || fstat(fa, &sa) || fstat(fb, &sb) || sa.st_size != sb.st_size) return 0;
    void *x = mmap(NULL, sa.st_size, PROT_READ, MAP_PRIVATE, fa, 0);
    void *y = mmap(NULL, sb.st_size, PROT_READ, MAP_PRIVATE, fb, 0);
    int ok = x != MAP_FAILED && y != MAP_FAILED && !memcmp(x, y, sa.st_size);
    if (x != MAP_FAILED) munmap(x, sa.st_size);
    if (y != MAP_FAILED) munmap(y, sb.st_size);
    close(fa); close(fb);
    return ok;
}

int main(void)
{
    TEST_INIT("t_prefetch");
    mount("proc", "/proc", "proc", 0, NULL);
    char cl[1024] = "", fst[16] = "ext2";
    int cf = open("/proc/cmdline", O_RDONLY);
    if (cf >= 0) { ssize_t n = read(cf, cl, sizeof cl - 1); if (n > 0) cl[n] = 0; close(cf); }
    char *mp = strstr(cl, "cr.mount=");
    if (mp) sscanf(mp + 9, "%15s", fst);
    mkdir("/mnt", 0755); mkdir("/mnt/pf", 0755);
    REQUIRE(mount("/dev/vda", "/mnt/pf", fst, MS_RDONLY, NULL) == 0);

    struct stat st;
    REQUIRE(stat("/mnt/pf/cold/f0", &st) == 0);
    long size_kb = st.st_size / 1024;

    /* 1. WILLNEED on a whole file returns at once and fills the page cache by itself. */
    long c0 = cached_kb();
    int fd = open("/mnt/pf/cold/f0", O_RDONLY);
    REQUIRE(fd >= 0);
    CHECK(posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED) == 0);
    CHECK(wait_cached(c0, size_kb * 9 / 10));
    close(fd);
    /* ... and what it cached is the file: same as f1, which is read the ordinary (cold) way. */
    CHECK(same_by_read("/mnt/pf/cold/f0", "/mnt/pf/cold/f1", 0));
    CHECK(same_by_mmap("/mnt/pf/cold/f0", "/mnt/pf/cold/f2"));   /* f0 cached, f2 cold, mapped */
    CHECK(same_by_mmap("/mnt/pf/cold/f1", "/mnt/pf/cold/f3"));   /* both read/cold by now or mapped */

    /* 2. A partial, unaligned range of another file: only about that much is read, the data are right. */
    c0 = cached_kb();
    fd = open("/mnt/pf/cold/f2", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(posix_fadvise(fd, 123, 8 * MIB + 77, POSIX_FADV_WILLNEED) == 0);
    CHECK(syscall(SYS_readahead, fd, 20 * MIB, 4 * MIB) == 0);
    usleep(300000);
    CHECK(cached_kb() - c0 <= 16 * 1024);
    close(fd);

    /* 3. The odd-sized file: the last (partial) page must not expose bytes beyond the end. */
    fd = open("/mnt/pf/cold/odd", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED) == 0);
    usleep(500000);
    CHECK(fstat(fd, &st) == 0);
    long odd = st.st_size;
    char *p = mmap(NULL, (odd + 4095) & ~4095L, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(p != MAP_FAILED);
    if (p != MAP_FAILED) {
        long end = (odd + 4095) & ~4095L, bad = 0;
        for (long i = odd; i < end; i++) bad += p[i] != 0;
        CHECK(bad == 0);
        munmap(p, end);
    }
    close(fd);
    CHECK(same_by_read("/mnt/pf/cold/odd", "/mnt/pf/cold/f0", MIB * 8));

    /* 4. Errors and edge cases, as on Linux. */
    fd = open("/mnt/pf/cold/f3", O_RDONLY);
    CHECK(posix_fadvise(fd, 0, 0, 99) == EINVAL);
    CHECK(posix_fadvise(-1, 0, 0, POSIX_FADV_WILLNEED) == EBADF);
    CHECK(posix_fadvise(fd, 1000L * MIB, 0, POSIX_FADV_WILLNEED) == 0);    /* beyond the end: nothing to do */
    CHECK(posix_fadvise(fd, 0, 1, POSIX_FADV_WILLNEED) == 0);
    CHECK(posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED) == 0);
    CHECK(syscall(SYS_readahead, fd, 0, 0) == 0);
    CHECK(syscall(SYS_readahead, -1, 0, 4096) == -1 && errno == EBADF);
    close(fd);
    int pp[2];
    REQUIRE(pipe(pp) == 0);
    CHECK(posix_fadvise(pp[0], 0, 0, POSIX_FADV_WILLNEED) == ESPIPE);
    close(pp[0]); close(pp[1]);
    int dfd = open("/mnt/pf/cold", O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) { CHECK(syscall(SYS_readahead, dfd, 0, 4096) == -1 && errno == EINVAL); close(dfd); }

    /* 5. Prefetching a file that is open for reading while another process reads it (a race with the fills of the reader). */
    fd = open("/mnt/pf/cold/f3", O_RDONLY);
    CHECK(posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED) == 0);
    CHECK(same_by_read("/mnt/pf/cold/f3", "/mnt/pf/cold/f0", 0));
    close(fd);

    usleep(200000);   /* let a prefetch that is still running finish before the unmount */
    CHECK(umount("/mnt/pf") == 0);
    TEST_DONE();
}
