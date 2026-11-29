/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Disk file system test: checks an ext2 image built by tools/mkext2-test.py and
 * mounted by the kernel (virtio-blk) against the manifest stored in the image.
 *
 *   t_disk [mount-directory]        default "/", where the kernel mounts the boot disk
 *
 * Works on stock Linux too if the image is loop-mounted (or just unpacked) somewhere,
 * except for the checks marked Pomelo-only below.  As PID 1 (init=/bin/t_disk) the
 * exit status becomes the kernel's verdict.
 */
#define _GNU_SOURCE
#include "test.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define PG 4096
#define FNV_INIT 0xcbf29ce484222325ULL

static const char *root = "/";
static char modified[PATH_MAX];           /* file changed by test_write: skipped by the re-check */

static uint64_t fnv(const unsigned char *p, size_t n, uint64_t h)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

static const char *full(const char *rel)
{
    static char buf[4][PATH_MAX];
    static int next;
    char *b = buf[next++ & 3];
    snprintf(b, PATH_MAX, "%s/%s", strcmp(root, "/") ? root : "", rel);
    return b;
}

/* pread() until len bytes or EOF: a single call may legitimately return less. */
static long long pread_all(int fd, void *buf, size_t len, off_t off)
{
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, (char *)buf + done, len - done, off + (off_t)done);
        if (n < 0)
            return -1;
        if (n == 0)
            break;
        done += (size_t)n;
    }
    return (long long)done;
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Checksum of a whole file through read(), in deliberately odd-sized pieces. */
static int file_sum(const char *path, uint64_t *sum, off_t *len)
{
    static unsigned char buf[7919];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    uint64_t h = FNV_INIT;
    off_t total = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        h = fnv(buf, (size_t)n, h);
        total += n;
    }
    close(fd);
    if (n < 0)
        return -1;
    *sum = h;
    *len = total;
    return 0;
}

static void check_file(const char *rel, unsigned mode, long long size, uint64_t want, int verbose)
{
    const char *path = full(rel);
    struct stat st;
    if (stat(path, &st) != 0) {
        printf("%s: FAILED stat(%s): %s\n", t_name, path, strerror(errno));
        t_failures++;
        return;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 07777) != mode || st.st_size != size) {
        printf("%s: FAILED %s: mode %o size %lld, expected regular %o size %lld\n", t_name, path,
               (unsigned)st.st_mode, (long long)st.st_size, mode, size);
        t_failures++;
    }
    uint64_t sum = 0;
    off_t len = 0;
    double t0 = now();
    if (file_sum(path, &sum, &len) != 0 || len != size || sum != want) {
        printf("%s: FAILED %s: read %lld bytes, checksum %016llx, expected %lld bytes, %016llx\n", t_name, path,
               (long long)len, (unsigned long long)sum, size, (unsigned long long)want);
        t_failures++;
    }
    double cold = now() - t0;
    if (verbose && size >= (1 << 20)) {
        /* Again, now from the page cache: the difference is what the disk cost. */
        t0 = now();
        CHECK(file_sum(path, &sum, &len) == 0 && sum == want);
        double warm = now() - t0;
        printf("%s: read %s: %.1f MiB, first read %.2f s (%.0f MiB/s), cached %.2f s (%.0f MiB/s)\n", t_name, rel,
               size / 1048576.0, cold, cold > 0 ? size / 1048576.0 / cold : 0.0,
               warm, warm > 0 ? size / 1048576.0 / warm : 0.0);
    }
}

/* mmap(PROT_READ, MAP_PRIVATE) must show exactly what read() returns. */
static void check_mmap(const char *rel, long long size, uint64_t want)
{
    if (size == 0)
        return;
    const char *path = full(rel);
    int fd = open(path, O_RDONLY);
    REQUIRE(fd >= 0);
    size_t maplen = ((size_t)size + PG - 1) & ~(size_t)(PG - 1);
    unsigned char *m = mmap(NULL, maplen, PROT_READ, MAP_PRIVATE, fd, 0);
    REQUIRE(m != MAP_FAILED);
    uint64_t sum = fnv(m, (size_t)size, FNV_INIT);
    if (sum != want) {
        printf("%s: FAILED mmap of %s: checksum %016llx, expected %016llx\n", t_name, path,
               (unsigned long long)sum, (unsigned long long)want);
        t_failures++;
    }
    /* The rest of the last page is zero, not stale disk contents. */
    int clean = 1;
    for (size_t i = (size_t)size; i < maplen; i++)
        clean &= m[i] == 0;
    CHECK(clean);
    /* A few pages compared directly against pread(), back to front. */
    unsigned char buf[PG];
    for (long long off = (size - 1) / PG * PG, n = 0; off >= 0 && n < 8; off -= 37 * PG, n++) {
        size_t len = (size_t)(size - off < PG ? size - off : PG);
        CHECK(pread(fd, buf, len, off) == (ssize_t)len);
        CHECK(memcmp(buf, m + off, len) == 0);
    }
    CHECK(munmap(m, maplen) == 0);
    close(fd);
}

static void check_zero(const char *rel, long long off, long long len)
{
    static unsigned char buf[65536];
    int fd = open(full(rel), O_RDONLY);
    REQUIRE(fd >= 0);
    int zero = 1;
    while (len > 0) {
        size_t want = len < (long long)sizeof buf ? (size_t)len : sizeof buf;
        ssize_t n = pread(fd, buf, want, off);
        if (n != (ssize_t)want) {
            zero = 0;
            break;
        }
        for (size_t i = 0; i < want; i++)
            zero &= buf[i] == 0;
        off += n;
        len -= n;
    }
    close(fd);
    if (!zero) {
        printf("%s: FAILED %s: hole does not read as zeros\n", t_name, rel);
        t_failures++;
    }
}

static int count_entries(const char *rel, int *dups)
{
    DIR *d = opendir(full(rel));
    if (!d)
        return -1;
    static unsigned char seen[10000];
    memset(seen, 0, sizeof seen);
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        n++;
        /* Names of the form f<number> must each appear exactly once. */
        if (e->d_name[0] == 'f' && e->d_name[1] >= '0' && e->d_name[1] <= '9') {
            int i = atoi(e->d_name + 1);
            if (i >= 0 && i < (int)sizeof seen && seen[i]++)
                (*dups)++;
        }
    }
    closedir(d);
    return n;
}

/* Writing to a disk-backed file changes the page cache only; it must behave
 * like any file and must not disturb the neighbours (checked by the caller,
 * which re-verifies every other file afterwards). */
static void test_write(const char *rel, long long size)
{
    const char *path = full(rel);
    snprintf(modified, sizeof modified, "%s", rel);
    int fd = open(path, O_RDWR);
    REQUIRE(fd >= 0);
    unsigned char *before = malloc((size_t)size), *after = malloc((size_t)size + PG);
    REQUIRE(before && after);
    REQUIRE(pread_all(fd, before, (size_t)size, 0) == size);

    /* A private writable mapping first: copy-on-write, the file stays as it is. */
    unsigned char *m = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 2 * PG);
    REQUIRE(m != MAP_FAILED);
    memset(m + 100, 0x5a, 2 * PG);
    CHECK(pread(fd, after, 3 * PG, 2 * PG) == 3 * PG && memcmp(after, before + 2 * PG, 3 * PG) == 0);
    CHECK(m[100] == 0x5a && m[99] == before[2 * PG + 99]);
    CHECK(munmap(m, 3 * PG) == 0);

    /* Overwrite a range that straddles pages, some never read before by this fd position. */
    long long at = size / 2 + 123;
    unsigned char patch[5000];
    memset(patch, 0xa5, sizeof patch);
    CHECK(pwrite(fd, patch, sizeof patch, at) == (ssize_t)sizeof patch);
    memcpy(before + at, patch, sizeof patch);
    CHECK(pread_all(fd, after, (size_t)size, 0) == size);
    CHECK(memcmp(before, after, (size_t)size) == 0);

    /* A second descriptor and a shared mapping see the modified file. */
    int fd2 = open(path, O_RDONLY);
    REQUIRE(fd2 >= 0);
    unsigned char *sh = mmap(NULL, (size_t)size, PROT_READ, MAP_SHARED, fd2, 0);
    REQUIRE(sh != MAP_FAILED);
    CHECK(memcmp(sh, before, (size_t)size) == 0);
    CHECK(munmap(sh, (size_t)size) == 0);
    close(fd2);

    /* Extend, then cut back into the old contents and grow again: the cut part is zeros. */
    CHECK(pwrite(fd, "tail", 4, size + 10) == 4);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == size + 14);
    CHECK(pread(fd, after, 14, size) == 14 && memcmp(after, "\0\0\0\0\0\0\0\0\0\0tail", 14) == 0);
    long long cut = size / 4 + 77;
    CHECK(ftruncate(fd, cut) == 0);
    CHECK(ftruncate(fd, size) == 0);
    memset(before + cut, 0, (size_t)(size - cut));
    CHECK(pread_all(fd, after, (size_t)size + PG, 0) == size);
    CHECK(memcmp(before, after, (size_t)size) == 0);
    free(before);
    free(after);
    close(fd);
}

static void run_prog(const char *rel)
{
    const char *path = full(rel);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0)
            dup2(null, 1);
        execl(path, path, (char *)NULL);
        _exit(120);
    }
    CHECK_CHILD_EXIT(pid, 0);
}

/* One pass over the manifest.  Pass 0 checks everything; pass 1 re-reads the
 * regular files after the write test (cached pages now) to prove nothing else changed. */
static int scan_manifest(int pass)
{
    FILE *f = fopen(full("disktest/MANIFEST"), "r");
    REQUIRE(f != NULL);
    char line[PATH_MAX + 256], a[PATH_MAX], b[PATH_MAX];
    int lines = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned mode;
        long long size, off;
        unsigned long long sum;
        int count;
        lines++;
        line[strcspn(line, "\n")] = 0;
        if (sscanf(line, "F %o %lld %llx %s", &mode, &size, &sum, a) == 4) {
            if (pass == 1 && !strcmp(a, modified))
                continue;
            check_file(a, mode, size, sum, pass == 0);
            if (pass == 0)
                check_mmap(a, size, sum);
        } else if (pass == 1) {
            continue;
        } else if (sscanf(line, "D %o %s", &mode, a) == 2) {
            struct stat st;
            CHECK(stat(full(a), &st) == 0);
            if (!S_ISDIR(st.st_mode) || (st.st_mode & 07777) != mode) {
                printf("%s: FAILED %s: mode %o, expected directory %o\n", t_name, a, (unsigned)st.st_mode, mode);
                t_failures++;
            }
        } else if (sscanf(line, "L %s %[^\n]", a, b) == 2) {
            char target[PATH_MAX];
            struct stat st;
            CHECK(lstat(full(a), &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == (off_t)strlen(b));
            ssize_t n = readlink(full(a), target, sizeof target - 1);
            if (n < 0 || (size_t)n != strlen(b) || memcmp(target, b, (size_t)n)) {
                printf("%s: FAILED readlink(%s): got %.*s, expected %s\n", t_name, a, n < 0 ? 0 : (int)n, target, b);
                t_failures++;
            }
        } else if (sscanf(line, "H %s %s", a, b) == 2) {
            struct stat sa, sb;
            CHECK(stat(full(a), &sa) == 0 && stat(full(b), &sb) == 0);
            CHECK(sa.st_ino == sb.st_ino && sa.st_size == sb.st_size);
        } else if (sscanf(line, "N %d %s", &count, a) == 2) {
            int dups = 0, n = count_entries(a, &dups);
            if (n != count || dups) {
                printf("%s: FAILED %s: %d entries (%d duplicates), expected %d\n", t_name, a, n, dups, count);
                t_failures++;
            }
        } else if (sscanf(line, "Z %lld %lld %s", &off, &size, a) == 3) {
            check_zero(a, off, size);
        } else if (sscanf(line, "X %llx %s", &sum, a) == 2) {
            /* Pomelo-only: the initramfs file of the same name wins over the disk's. */
            if (on_pomelo() && !strcmp(root, "/")) {
                uint64_t got = 0;
                off_t len;
                CHECK(file_sum(full(a), &got, &len) == 0);
                CHECK(got != sum);
            }
        } else if (sscanf(line, "E %s", a) == 1) {
            run_prog(a);
        } else {
            printf("%s: FAILED manifest line %d not understood: %s\n", t_name, lines, line);
            t_failures++;
        }
    }
    fclose(f);
    return lines;
}

int main(int argc, char **argv)
{
    TEST_INIT("t_disk");
    if (argc > 1)
        root = argv[1];

    int lines = scan_manifest(0);
    CHECK(lines > 20);

    /* Symlinks resolve across disk directories; the long one is a "slow" symlink. */
    char buf[64] = { 0 };
    int fd = open(full("disktest/link_long"), O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof buf - 1) == 10 && !strcmp(buf, "deep file\n"));
    close(fd);
    fd = open(full("disktest/link_short"), O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, 1) == 1 && buf[0] == '1');
    close(fd);
    CHECK(open(full("disktest/link_dangling"), O_RDONLY) == -1 && errno == ENOENT);

    /* The disk merged into the existing tree: both sources are visible side by side. */
    if (on_pomelo() && !strcmp(root, "/")) {
        struct stat st;
        CHECK(stat("/etc/passwd", &st) == 0);            /* initramfs */
        CHECK(stat("/etc/disk-release", &st) == 0);      /* disk */
        CHECK(stat("/bin", &st) == 0 && stat("/dev/null", &st) == 0);
    }

    struct stat st;
    REQUIRE(stat(full("disktest/big.bin"), &st) == 0);
    test_write("disktest/big.bin", st.st_size);

    /* Every other file is exactly as before (now served from the page cache). */
    scan_manifest(1);

    /* Destructive checks last.  The two names of a hard link are one file: a write
     * through one shows in the other. */
    fd = open(full("disktest/hard_a"), O_WRONLY);
    CHECK(fd >= 0 && pwrite(fd, "HARD", 4, 5000) == 4);
    close(fd);
    fd = open(full("disktest/hard_b"), O_RDONLY);
    CHECK(fd >= 0 && pread(fd, buf, 4, 5000) == 4 && !memcmp(buf, "HARD", 4));
    close(fd);

    /* New files can be created inside a disk directory (in memory), and disk files removed. */
    fd = open(full("disktest/dir/new-file"), O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "new", 3) == 3);
    close(fd);
    CHECK(unlink(full("disktest/dir/new-file")) == 0);
    CHECK(unlink(full("disktest/many/f0007")) == 0);
    CHECK(access(full("disktest/many/f0007"), F_OK) == -1 && errno == ENOENT);
    CHECK(access(full("disktest/many/f0008"), F_OK) == 0);

    TEST_DONE();
}
