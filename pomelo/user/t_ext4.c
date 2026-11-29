/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* ext4 read/write through the real system calls: mount a scratch disk
 * (/dev/vda, ext2/3/4), create, write, copy, rename, link, truncate and
 * delete files, unmount, mount again and check that everything survived.
 * Run by tools/ext4-sys-test.py (the disk must be a fresh scratch image).
 * Needs root. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>
#include "test.h"

#define MP "/mnt/e4"
static const char *DISK = "/dev/vda";

static void pattern(unsigned char *buf, size_t len, unsigned seed)
{
    unsigned x = seed * 2654435761u + 1;
    for (size_t i = 0; i < len; i++) {
        x = x * 1103515245u + 12345u;
        buf[i] = (unsigned char)(x >> 16);
    }
}

static int put(const char *path, size_t len, unsigned seed, mode_t mode)
{
    unsigned char *buf = malloc(len ? len : 1);
    pattern(buf, len, seed);
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) { free(buf); return -1; }
    size_t done = 0;
    while (done < len) {
        size_t n = len - done > 30000 ? 30000 : len - done;
        ssize_t w = write(fd, buf + done, n);
        if (w <= 0) { close(fd); free(buf); return -1; }
        done += (size_t)w;
    }
    int r = fsync(fd);
    close(fd);
    free(buf);
    return r;
}

static int check(const char *path, size_t len, unsigned seed)
{
    unsigned char *want = malloc(len ? len : 1), *got = malloc(len + 1);
    pattern(want, len, seed);
    int fd = open(path, O_RDONLY);
    int ok = fd >= 0;
    if (ok) {
        size_t done = 0;
        ssize_t r;
        while (done < len + 1 && (r = read(fd, got + done, len + 1 - done)) > 0)
            done += (size_t)r;
        ok = done == len && memcmp(want, got, len) == 0;
        close(fd);
    }
    free(want); free(got);
    return ok;
}

static int same_file(const char *a, const char *b)
{
    int fa = open(a, O_RDONLY), fb = open(b, O_RDONLY), ok = fa >= 0 && fb >= 0;
    char x[8192], y[8192];
    while (ok) {
        ssize_t n = read(fa, x, sizeof x), m = read(fb, y, sizeof y);
        if (n < 0 || m < 0) { ok = 0; break; }
        if (n != m) {
            /* short reads: compare what both have */
            ok = 0; break;
        }
        if (n == 0) break;
        if (memcmp(x, y, (size_t)n)) ok = 0;
    }
    if (fa >= 0) close(fa);
    if (fb >= 0) close(fb);
    return ok;
}

static int copy_tree_files(const char *from, const char *to, int *count)
{
    DIR *d = opendir(from);
    if (!d) return -1;
    struct dirent *e;
    int bad = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char src[512], dst[512];
        snprintf(src, sizeof src, "%s/%s", from, e->d_name);
        snprintf(dst, sizeof dst, "%s/%s", to, e->d_name);
        struct stat st;
        if (lstat(src, &st) || !S_ISREG(st.st_mode)) continue;
        int in = open(src, O_RDONLY), out = open(dst, O_CREAT | O_WRONLY | O_TRUNC, st.st_mode & 0777);
        if (in < 0 || out < 0) { bad++; if (in >= 0) close(in); if (out >= 0) close(out); continue; }
        char buf[16384];
        ssize_t n;
        while ((n = read(in, buf, sizeof buf)) > 0)
            if (write(out, buf, (size_t)n) != n) { bad++; break; }
        close(in); close(out);
        (*count)++;
    }
    closedir(d);
    return bad;
}

static void phase_write(void)
{
    struct stat st;
    printf("t_ext4: phase write\n");
    CHECK(mkdir(MP "/a", 0755) == 0);
    CHECK(mkdir(MP "/a/b", 0700) == 0);
    CHECK(mkdir(MP "/a/b/c", 0755) == 0);
    CHECK(put(MP "/a/empty", 0, 1, 0644) == 0);
    CHECK(put(MP "/a/one", 1, 2, 0644) == 0);
    CHECK(put(MP "/a/b/f4095", 4095, 3, 0600) == 0);
    CHECK(put(MP "/a/b/f4096", 4096, 4, 0644) == 0);
    CHECK(put(MP "/a/b/f4097", 4097, 5, 0644) == 0);
    CHECK(put(MP "/a/b/c/big", 5 * 1024 * 1024 + 123, 6, 0644) == 0);
    CHECK(check(MP "/a/b/c/big", 5 * 1024 * 1024 + 123, 6));
    CHECK(stat(MP "/a/b/c/big", &st) == 0 && st.st_size == 5 * 1024 * 1024 + 123 && st.st_nlink == 1);

    /* rewrite in the middle through a second descriptor */
    int fd = open(MP "/a/b/c/big", O_WRONLY);
    CHECK(fd >= 0);
    unsigned char patch[50000];
    memset(patch, 0xAB, sizeof patch);
    CHECK(pwrite(fd, patch, sizeof patch, 1000000) == (ssize_t)sizeof patch);
    CHECK(fsync(fd) == 0);
    close(fd);
    unsigned char *want = malloc(5 * 1024 * 1024 + 123);
    pattern(want, 5 * 1024 * 1024 + 123, 6);
    memset(want + 1000000, 0xAB, sizeof patch);
    fd = open(MP "/a/b/c/big", O_RDONLY);
    unsigned char *got = malloc(5 * 1024 * 1024 + 200);
    ssize_t total = 0, r;
    while (total < 5 * 1024 * 1024 + 200 && (r = read(fd, got + total, 65536 < 5 * 1024 * 1024 + 200 - total ? 65536 : 5 * 1024 * 1024 + 200 - total)) > 0) total += r;
    close(fd);
    CHECK(total == 5 * 1024 * 1024 + 123 && memcmp(got, want, (size_t)total) == 0);
    free(want); free(got);

    printf("t_ext4: sparse\n");
    /* sparse file */
    fd = open(MP "/a/sparse", O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0);
    CHECK(pwrite(fd, "head", 4, 0) == 4);
    CHECK(pwrite(fd, "tail", 4, 20 * 1024 * 1024) == 4);
    CHECK(fsync(fd) == 0);
    close(fd);
    CHECK(stat(MP "/a/sparse", &st) == 0 && st.st_size == 20 * 1024 * 1024 + 4);

    printf("t_ext4: truncate\n");
    /* truncate down and up */
    CHECK(put(MP "/a/trunc", 200000, 7, 0644) == 0);
    fd = open(MP "/a/trunc", O_RDWR);
    CHECK(fd >= 0 && ftruncate(fd, 5000) == 0);
    CHECK(fsync(fd) == 0);
    CHECK(ftruncate(fd, 9000) == 0);
    CHECK(fsync(fd) == 0);
    close(fd);
    CHECK(stat(MP "/a/trunc", &st) == 0 && st.st_size == 9000);

    printf("t_ext4: links\n");
    /* symlinks and hard links */
    CHECK(symlink("b/f4096", MP "/a/ln_short") == 0);
    char longt[300];
    memset(longt, 'x', sizeof longt - 1); longt[sizeof longt - 1] = 0;
    CHECK(symlink(longt, MP "/a/ln_long") == 0);
    CHECK(link(MP "/a/b/f4096", MP "/a/hard") == 0);
    CHECK(stat(MP "/a/hard", &st) == 0 && st.st_nlink == 2);

    /* attributes */
    CHECK(chmod(MP "/a/one", 0751) == 0);
    CHECK(chown(MP "/a/b/f4097", 1234, 5678) == 0);

    /* rename: file across directories, over an existing file, a directory */
    CHECK(put(MP "/a/victim", 100, 8, 0644) == 0);
    CHECK(rename(MP "/a/b/f4097", MP "/a/moved") == 0);
    CHECK(put(MP "/a/over", 3000, 9, 0644) == 0);
    CHECK(rename(MP "/a/over", MP "/a/victim") == 0);
    CHECK(rename(MP "/a/b/c", MP "/a/c2") == 0);
    CHECK(mkdir(MP "/emptydir", 0755) == 0);
    CHECK(rename(MP "/a/b", MP "/emptydir") == 0);

    /* unlink an open file: still readable, space returned on close */
    CHECK(put(MP "/openfile", 100000, 10, 0644) == 0);
    fd = open(MP "/openfile", O_RDONLY);
    struct statfs sf1, sf2;
    CHECK(statfs(MP, &sf1) == 0);
    CHECK(unlink(MP "/openfile") == 0);
    unsigned char b[100];
    CHECK(read(fd, b, sizeof b) == (ssize_t)sizeof b);
    close(fd);
    CHECK(statfs(MP, &sf2) == 0 && sf2.f_bfree >= sf1.f_bfree + 20);

    printf("t_ext4: many\n");
    /* a directory with many entries */
    CHECK(mkdir(MP "/many", 0755) == 0);
    for (int i = 0; i < 700; i++) {
        char p[100];
        snprintf(p, sizeof p, MP "/many/entry_with_a_longish_name_%04d", i);
        int f = open(p, O_CREAT | O_WRONLY, 0644);
        CHECK(f >= 0);
        if (f >= 0) { dprintf(f, "%d\n", i); close(f); }
    }
    for (int i = 0; i < 700; i += 3) {
        char p[100];
        snprintf(p, sizeof p, MP "/many/entry_with_a_longish_name_%04d", i);
        CHECK(unlink(p) == 0);
    }

    /* copy the programs in /bin */
    CHECK(mkdir(MP "/bin", 0755) == 0);
    int count = 0;
    CHECK(copy_tree_files("/bin", MP "/bin", &count) == 0);
    CHECK(count > 20);
    printf("t_ext4: copied %d files from /bin\n", count);
}

static void phase_verify(const char *label)
{
    struct stat st;
    char p[512];
    printf("t_ext4: verifying (%s)\n", label);
    CHECK(check(MP "/emptydir/f4095", 4095, 3));
    CHECK(check(MP "/emptydir/f4096", 4096, 4));
    CHECK(check(MP "/a/moved", 4097, 5));
    CHECK(stat(MP "/a/moved", &st) == 0 && st.st_uid == 1234 && st.st_gid == 5678);
    CHECK(check(MP "/a/victim", 3000, 9));
    CHECK(check(MP "/a/one", 1, 2));
    CHECK(stat(MP "/a/one", &st) == 0 && (st.st_mode & 07777) == 0751);
    CHECK(stat(MP "/a/hard", &st) == 0 && st.st_nlink == 2 && st.st_size == 4096);
    CHECK(stat(MP "/a/c2/big", &st) == 0 && st.st_size == 5 * 1024 * 1024 + 123);
    CHECK(stat(MP "/a/sparse", &st) == 0 && st.st_size == 20 * 1024 * 1024 + 4);
    int fd = open(MP "/a/sparse", O_RDONLY);
    char tail[4] = {0}, mid[8] = {1, 1, 1, 1, 1, 1, 1, 1};
    CHECK(fd >= 0 && pread(fd, tail, 4, 20 * 1024 * 1024) == 4 && memcmp(tail, "tail", 4) == 0);
    CHECK(pread(fd, mid, 8, 10 * 1024 * 1024) == 8 && mid[0] == 0 && mid[7] == 0);
    close(fd);
    CHECK(stat(MP "/a/trunc", &st) == 0 && st.st_size == 9000);
    unsigned char tb[9000];
    fd = open(MP "/a/trunc", O_RDONLY);
    CHECK(fd >= 0 && read(fd, tb, sizeof tb) == 9000);
    unsigned char *want = malloc(5000);
    pattern(want, 5000, 7);
    CHECK(memcmp(tb, want, 5000) == 0);
    int zero = 1;
    for (int i = 5000; i < 9000; i++) if (tb[i]) zero = 0;
    CHECK(zero);   /* truncated data must not come back */
    free(want);
    close(fd);
    char link[400];
    ssize_t n = readlink(MP "/a/ln_short", link, sizeof link);
    CHECK(n == 7 && memcmp(link, "b/f4096", 7) == 0);
    n = readlink(MP "/a/ln_long", link, sizeof link);
    CHECK(n == 299);
    CHECK(stat(MP "/openfile", &st) != 0);
    int present = 0;
    for (int i = 0; i < 700; i++) {
        snprintf(p, sizeof p, MP "/many/entry_with_a_longish_name_%04d", i);
        if (stat(p, &st) == 0) present++;
    }
    CHECK(present == 700 - 234);
    /* every copied program is identical to the original */
    DIR *d = opendir(MP "/bin");
    int same = 0, differ = 0;
    struct dirent *e;
    while (d && (e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char a[512], b[512];
        snprintf(a, sizeof a, "/bin/%s", e->d_name);
        snprintf(b, sizeof b, MP "/bin/%s", e->d_name);
        if (same_file(a, b)) same++; else { differ++; printf("t_ext4: %s differs\n", e->d_name); }
    }
    if (d) closedir(d);
    CHECK(differ == 0 && same > 20);
}

int main(void)
{
    TEST_INIT("t_ext4");
    if (geteuid() != 0) { printf("t_ext4: not root, skipped\n"); return 0; }
    {
        static const char *cands[] = {"/dev/vda", "/dev/nvme0n1", "/dev/sda"};
        for (unsigned i = 0; i < 3; i++)
            if (access(cands[i], F_OK) == 0) { DISK = cands[i]; break; }
    }
    mkdir("/mnt", 0755);
    mkdir(MP, 0755);
    REQUIRE(mount(DISK, MP, "ext4", 0, "") == 0);
    struct statfs sf;
    CHECK(statfs(MP, &sf) == 0 && sf.f_type == 0xEF53);
    phase_write();
    CHECK(umount2(MP, 0) == 0);
    REQUIRE(mount(DISK, MP, "ext4", 0, "") == 0);
    phase_verify("after remount");
    /* read-only remount refuses writes */
    CHECK(umount2(MP, 0) == 0);
    REQUIRE(mount(DISK, MP, "ext4", MS_RDONLY, "") == 0);
    CHECK(open(MP "/newfile", O_CREAT | O_WRONLY, 0644) < 0 && errno == EROFS);
    CHECK(unlink(MP "/a/one") < 0 && errno == EROFS);
    phase_verify("read-only mount");
    CHECK(umount2(MP, 0) == 0);
    TEST_DONE();
}
