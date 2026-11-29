/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* PomeloFS test.  Kernel command line: pfs=<ro|rw>[,subvol=NAME][,passphrase=TEXT]  [space]
 *
 * Mounts /dev/vda as pomelofs, optionally performs a scripted series of changes,
 * prints a manifest of the tree (sizes, FNV-1a hashes, symlink targets) and
 * unmounts.  tools/pfs-test.py compares the manifest with what pomelofs-tool
 * finds on the image afterwards and runs its fsck.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define MNT "/mnt/pfs"
static int failures;
static char dev[64] = "/dev/vda";
#define CHECK(c) do { int saved_errno_; errno = 0; int ok_ = !!(c); saved_errno_ = errno; if (!ok_) { printf("t_pfs: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, saved_errno_, strerror(saved_errno_)); failures++; } } while (0)

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

static unsigned char pat(unsigned seed, uint64_t off) { return (unsigned char)((seed * 131u + off * 7u + (off >> 8)) & 0xff); }

static int make_file(const char *path, unsigned seed, size_t len)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0)
        return -1;
    unsigned char buf[16384];
    for (size_t at = 0; at < len;) {
        size_t n = len - at < sizeof buf ? len - at : sizeof buf;
        for (size_t i = 0; i < n; i++)
            buf[i] = pat(seed, at + i);
        if (write(fd, buf, n) != (ssize_t)n) {
            close(fd);
            return -1;
        }
        at += n;
    }
    return close(fd);
}

static int verify(const char *path, unsigned seed, size_t len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    unsigned char buf[16384];
    size_t at = 0;
    ssize_t n;
    int ok = 1;
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        for (ssize_t i = 0; i < n && ok; i++)
            if (buf[i] != pat(seed, at + (size_t)i))
                ok = 0;
        at += (size_t)n;
    }
    close(fd);
    return ok && at == len;
}

static int g_emit = 1;
static uint64_t g_sum = 0xcbf29ce484222325ULL;
static void line(const char *text)
{
    g_sum = fnv(g_sum, (const unsigned char *)text, strlen(text));
    if (g_emit)
        fputs(text, stdout);
}

static uint64_t hash_file(const char *path)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    int fd = open(path, O_RDONLY);
    unsigned char b[8192];
    ssize_t n;
    while (fd >= 0 && (n = read(fd, b, sizeof b)) > 0)
        h = fnv(h, b, (size_t)n);
    if (fd >= 0)
        close(fd);
    return h;
}

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void manifest(const char *dir, const char *rel)
{
    DIR *d = opendir(dir);
    if (!d) {
        printf("t_pfs: FAILED opendir %s\n", dir);
        failures++;
        return;
    }
    char *names[4096];
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < 4096)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            names[n++] = strdup(e->d_name);
    closedir(d);
    qsort(names, (size_t)n, sizeof *names, by_name);
    for (int i = 0; i < n; i++) {
        char full[1024], r[1024];
        snprintf(full, sizeof full, "%s/%s", dir, names[i]);
        snprintf(r, sizeof r, "%s/%s", rel, names[i]);
        struct stat st;
        if (lstat(full, &st)) {
            printf("t_pfs: FAILED lstat %s\n", full);
            failures++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            { char l[1300]; snprintf(l, sizeof l, "MANIFEST D %s\n", r); line(l); }
            manifest(full, r);
        } else if (S_ISLNK(st.st_mode)) {
            char t[1024];
            ssize_t k = readlink(full, t, sizeof t - 1);
            t[k > 0 ? k : 0] = 0;
            { char l[2400]; snprintf(l, sizeof l, "MANIFEST L %s %s\n", t, r); line(l); }
        } else {
            uint64_t h = 0xcbf29ce484222325ULL;
            int fd = open(full, O_RDONLY);
            unsigned char buf[8192];
            ssize_t got;
            while (fd >= 0 && (got = read(fd, buf, sizeof buf)) > 0)
                h = fnv(h, buf, (size_t)got);
            if (fd >= 0)
                close(fd);
            { char l[1300]; snprintf(l, sizeof l, "MANIFEST F %lld %016llx %s\n", (long long)st.st_size, (unsigned long long)h, r); line(l); }
        }
        free(names[i]);
    }
}

static void script(void)
{
    char path[256];
    CHECK(mkdir(MNT "/a", 0755) == 0);
    CHECK(mkdir(MNT "/a/b", 0700) == 0);
    CHECK(make_file(MNT "/a/small.txt", 1, 100) == 0 && verify(MNT "/a/small.txt", 1, 100));
    CHECK(make_file(MNT "/a/b/big.bin", 2, 3 * 1024 * 1024 + 123) == 0 && verify(MNT "/a/b/big.bin", 2, 3 * 1024 * 1024 + 123));
    CHECK(make_file(MNT "/empty", 0, 0) == 0);
    /* many files in one directory */
    CHECK(mkdir(MNT "/many", 0755) == 0);
    for (int i = 0; i < 400; i++) {
        snprintf(path, sizeof path, MNT "/many/file number %03d with a long name.txt", i);
        if (make_file(path, 100 + i, (size_t)i * 11) != 0) {
            CHECK(0);
            break;
        }
    }
    /* sparse file */
    int fd = open(MNT "/sparse.bin", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    CHECK(pwrite(fd, "end", 3, 1 << 20) == 3);
    CHECK(close(fd) == 0);
    /* links and symlinks */
    CHECK(link(MNT "/a/small.txt", MNT "/a/hard.txt") == 0);
    CHECK(symlink("small.txt", MNT "/a/sym") == 0);
    CHECK(symlink("/a/b/big.bin", MNT "/abs-link") == 0);
    struct stat st;
    CHECK(stat(MNT "/a/small.txt", &st) == 0 && st.st_nlink == 2);
    /* rename: same dir, across dirs, replacing a file, a directory */
    CHECK(rename(MNT "/a/small.txt", MNT "/a/renamed.txt") == 0);
    CHECK(make_file(MNT "/victim", 9, 5000) == 0);
    CHECK(rename(MNT "/a/renamed.txt", MNT "/victim") == 0);
    CHECK(verify(MNT "/victim", 1, 100));
    CHECK(rename(MNT "/a/b", MNT "/moved-dir") == 0);
    CHECK(verify(MNT "/moved-dir/big.bin", 2, 3 * 1024 * 1024 + 123));
    /* overwrite in the middle, truncate shorter and longer */
    fd = open(MNT "/moved-dir/big.bin", O_WRONLY);
    CHECK(fd >= 0 && pwrite(fd, "OVERWRITTEN", 11, 1000000) == 11);
    CHECK(ftruncate(fd, 2000000) == 0);
    CHECK(close(fd) == 0);
    CHECK(make_file(MNT "/resize.bin", 5, 20000) == 0);
    CHECK(truncate(MNT "/resize.bin", 4097) == 0);
    CHECK(truncate(MNT "/resize.bin", 20000) == 0);
    fd = open(MNT "/resize.bin", O_RDONLY);
    unsigned char tail[15903];
    CHECK(fd >= 0 && pread(fd, tail, sizeof tail, 4097) == (ssize_t)sizeof tail);
    int zero = 1;
    for (size_t i = 0; i < sizeof tail; i++)
        zero &= tail[i] == 0;
    CHECK(zero);
    close(fd);
    /* unlink while open: data stays readable until close */
    CHECK(make_file(MNT "/doomed", 7, 300000) == 0);
    fd = open(MNT "/doomed", O_RDONLY);
    CHECK(fd >= 0 && unlink(MNT "/doomed") == 0 && access(MNT "/doomed", F_OK) != 0);
    unsigned char b2[4096];
    CHECK(read(fd, b2, sizeof b2) == (ssize_t)sizeof b2 && b2[1] == pat(7, 1));
    close(fd);
    /* FICLONE: a copy that shares the data, then diverges */
    {
        int in = open(MNT "/many/file number 399 with a long name.txt", O_RDONLY);
        int out = open(MNT "/clone", O_CREAT | O_WRONLY, 0644);
        CHECK(in >= 0 && out >= 0 && ioctl(out, 0x40049409UL, in) == 0);
        close(in);
        CHECK(pwrite(out, "DIVERGED", 8, 100) == 8);
        close(out);
        CHECK(verify(MNT "/many/file number 399 with a long name.txt", 100 + 399, 399 * 11));
    }
    /* copy_file_range in pieces (as cp does): shared blocks, same content, independent afterwards */
    {
        uint64_t before = hash_file(MNT "/moved-dir/big.bin");
        int in = open(MNT "/moved-dir/big.bin", O_RDONLY);
        int out = open(MNT "/cfr-copy", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        long long total = 0;
        ssize_t n;
        while ((n = copy_file_range(in, NULL, out, NULL, 1 << 20, 0)) > 0)
            total += n;
        CHECK(in >= 0 && out >= 0 && n == 0 && total == 2000000);
        close(in);
        CHECK(fsync(out) == 0);
        CHECK(hash_file(MNT "/cfr-copy") == before);
        CHECK(pwrite(out, "COPY-ONLY", 9, 123456) == 9);
        close(out);
        CHECK(hash_file(MNT "/moved-dir/big.bin") == before && hash_file(MNT "/cfr-copy") != before);
    }
    /* permissions and ownership survive */
    CHECK(chmod(MNT "/empty", 0600) == 0 && chown(MNT "/empty", 1234, 5678) == 0);
    /* remove: rmdir non-empty fails, empty works */
    CHECK(mkdir(MNT "/gone", 0755) == 0 && rmdir(MNT "/gone") == 0);
    CHECK(rmdir(MNT "/moved-dir") != 0 && errno == ENOTEMPTY);
    CHECK(make_file(MNT "/many/file number 007 with a long name.txt", 7, 33) == 0);
    sync();
    CHECK(statfs(MNT, (struct statfs[1]){{0}}) == 0);
}

struct pfs_ctl { uint32_t cmd, in_len; uint64_t in_ptr, out_ptr; uint32_t out_cap, out_len; };
#define PFS_CTL 0xc0205000UL

static int ctl(const char *path, uint32_t cmd, const void *in, size_t in_len, void *out, size_t cap, size_t *got)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return -1;
    struct pfs_ctl c = { cmd, (uint32_t)in_len, (uint64_t)(uintptr_t)in, (uint64_t)(uintptr_t)out, (uint32_t)cap, 0 };
    int r = ioctl(fd, PFS_CTL, &c);
    int e = errno;
    close(fd);
    if (got)
        *got = c.out_len;
    errno = e;
    return r;
}

static uint64_t tree_sum(const char *dir)
{
    g_emit = 0;
    g_sum = 0xcbf29ce484222325ULL;
    manifest(dir, "");
    g_emit = 1;
    return g_sum;
}

/* chattr +i / +a (FS_IOC_SETFLAGS), scrub, and data stored through a mapping that is gone before the write-back. */
static int set_fl(int fd, long v) { return ioctl(fd, 0x40086602UL, &v); }

static void extras_test(void)
{
    char out[1024];
    size_t got;
    int fd = open(MNT "/attr-file", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, "hello", 5) == 5 && fsync(fd) == 0);
    long fl = 0;
    CHECK(set_fl(fd, 0x10) == 0 && ioctl(fd, 0x80086601UL, &fl) == 0 && fl == 0x10);
    CHECK(write(fd, "x", 1) < 0 && errno == EPERM);
    close(fd);
    CHECK(open(MNT "/attr-file", O_WRONLY) < 0 && errno == EPERM);
    CHECK(truncate(MNT "/attr-file", 0) < 0 && errno == EPERM);
    CHECK(unlink(MNT "/attr-file") < 0 && errno == EPERM);
    CHECK(rename(MNT "/attr-file", MNT "/attr-other") < 0 && errno == EPERM);
    CHECK(chmod(MNT "/attr-file", 0600) < 0 && errno == EPERM);
    fd = open(MNT "/attr-file", O_RDONLY);
    CHECK(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED);
    CHECK(set_fl(fd, 0x20) == 0);   /* immutable -> append-only */
    close(fd);
    CHECK(open(MNT "/attr-file", O_WRONLY) < 0 && errno == EPERM);
    fd = open(MNT "/attr-file", O_WRONLY | O_APPEND);
    CHECK(fd >= 0 && write(fd, " world", 6) == 6 && pwrite(fd, "X", 1, 0) < 0 && errno == EPERM);
    close(fd);
    CHECK(unlink(MNT "/attr-file") < 0 && errno == EPERM);
    fd = open(MNT "/attr-file", O_RDONLY);
    char b[16] = "";
    CHECK(read(fd, b, 15) == 11 && !memcmp(b, "hello world", 11));
    CHECK(set_fl(fd, 0) == 0);
    close(fd);
    CHECK(unlink(MNT "/attr-file") == 0);
    { int dfd = open(MNT, O_RDONLY); CHECK(dfd >= 0 && set_fl(dfd, 0x40) < 0); close(dfd); }   /* unknown flag */
    /* a file that stays immutable on the image: the host check must still find it consistent */
    fd = open(MNT "/kept-immutable", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "keep", 4) == 4 && fsync(fd) == 0 && set_fl(fd, 0x10) == 0);
    close(fd);
    /* mapping: stores, unmap, unrelated write-back traffic, unmount (the caller) */
    fd = open(MNT "/mapped", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && ftruncate(fd, 8 << 20) == 0);
    unsigned char *m = mmap(NULL, 8 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED);
    for (size_t o = 0; o < (8u << 20); o += 4096) { m[o] = (unsigned char)(o >> 12); m[o + 4095] = 0x5a; }
    munmap(m, 8 << 20);
    close(fd);
    CHECK(make_file(MNT "/after-unmap", 91, 300000) == 0 && verify(MNT "/after-unmap", 91, 300000));
    sync();
    /* scrub: start, step until finished, no bad blocks */
    uint8_t in[9] = { 0 };
    CHECK(ctl(MNT, 9, in, 9, out, sizeof out - 1, &got) == 0);
    int fin = 0;
    for (int i = 0; i < 1000 && !fin; i++) {
        uint64_t budget = 4096;
        in[0] = 1;
        memcpy(in + 1, &budget, 8);
        CHECK(ctl(MNT, 9, in, 9, out, sizeof out - 1, &got) == 0);
        out[got < sizeof out ? got : sizeof out - 1] = 0;
        fin = strstr(out, "finished=1") != NULL;
    }
    CHECK(fin && strstr(out, "bad_blocks=0") && strstr(out, "meta_errors=0"));
    printf("t_pfs: scrub: %s", out);
}

/* Snapshots, listing, deletion and the change index from inside the running system. */
static void control_test(void)
{
    char out[4096];
    size_t got;
    uint8_t arg[64];
    uint64_t gen0;
    CHECK(ctl(MNT, 5, NULL, 0, &gen0, sizeof gen0, &got) == 0 && got == 8);
    arg[0] = 1;
    memcpy(arg + 1, "inside", 6);
    CHECK(ctl(MNT, 1, arg, 7, out, sizeof out, &got) == 0 && got == 8);
    CHECK(ctl(MNT, 1, arg, 7, out, sizeof out, &got) != 0);   /* name exists */
    uint64_t live_before = tree_sum(MNT);
    mkdir("/mnt/pfs-snap", 0755);
    CHECK(mount(dev, "/mnt/pfs-snap", "pomelofs", MS_RDONLY, "subvol=inside") == 0);
    CHECK(tree_sum("/mnt/pfs-snap") == live_before);
    /* change the live tree: the snapshot must not follow */
    CHECK(make_file(MNT "/after-snapshot", 33, 70000) == 0);
    CHECK(unlink(MNT "/victim") == 0);
    CHECK(make_file(MNT "/a/small.txt", 44, 10) == 0);
    CHECK(tree_sum("/mnt/pfs-snap") == live_before);
    CHECK(tree_sum(MNT) != live_before);
    CHECK(access("/mnt/pfs-snap/after-snapshot", F_OK) != 0 && access("/mnt/pfs-snap/victim", F_OK) == 0);
    CHECK(open("/mnt/pfs-snap/new", O_CREAT | O_WRONLY, 0644) < 0 && errno == EROFS);
    /* the list shows it, marked as mounted */
    CHECK(ctl(MNT, 2, NULL, 0, out, sizeof out - 1, &got) == 0);
    out[got < sizeof out ? got : sizeof out - 1] = 0;
    CHECK(strstr(out, " inside ") && strstr(out, "mounted"));
    /* cannot delete while mounted */
    CHECK(ctl(MNT, 3, "inside", 6, NULL, 0, NULL) != 0 && errno == EBUSY);
    CHECK(umount2("/mnt/pfs-snap", 0) == 0);
    /* change index: what changed since gen0 includes the new file */
    struct stat st;
    CHECK(stat(MNT "/after-snapshot", &st) == 0);
    static char big[1 << 16];
    CHECK(ctl(MNT, 4, &gen0, 8, big, sizeof big, &got) == 0 && got >= 8 + 16 && got <= sizeof big);
    if (got > sizeof big)
        got = sizeof big;
    int found = 0;
    for (size_t i = 8; i + 16 <= got; i += 16) {
        uint64_t ino, deleted;
        memcpy(&ino, big + i, 8);
        memcpy(&deleted, big + i + 8, 8);
        if (ino == (uint64_t)st.st_ino && !deleted)
            found = 1;
    }
    CHECK(found);
    CHECK(ctl(MNT, 3, "inside", 6, NULL, 0, NULL) == 0);
    CHECK(ctl(MNT, 2, NULL, 0, out, sizeof out - 1, &got) == 0);
    out[got < sizeof out ? got : sizeof out - 1] = 0;
    CHECK(!strstr(out, " inside "));
}

static void space_test(void)
{
    struct statfs a, b;
    sync();
    CHECK(statfs(MNT, &a) == 0 && a.f_bfree > 0);
    int fd = open(MNT "/fill.bin", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    static char buf[65536];
    memset(buf, 0xa5, sizeof buf);
    long long total = 0;
    ssize_t n;
    while ((n = write(fd, buf, sizeof buf)) > 0)
        total += n;
    int e = errno;
    CHECK(n == -1 && e == ENOSPC);
    close(fd);
    printf("t_pfs: wrote %lld bytes before the disk filled up\n", total);
    CHECK(unlink(MNT "/fill.bin") == 0);
    sync();
    CHECK(statfs(MNT, &b) == 0 && b.f_bfree + 16 >= a.f_bfree);
    CHECK(make_file(MNT "/after-full.txt", 70, 1234) == 0 && verify(MNT "/after-full.txt", 70, 1234));
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char cmdline[2048] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *spec = strstr(cmdline, "pfs=");
    char opts[256] = "";
    char mode[8] = "";
    if (!spec || sscanf(spec + 4, "%7[^, \n]", mode) < 1) {
        printf("t_pfs: no pfs=<ro|rw> on the kernel command line\n");
        return 1;
    }
    char *comma = strchr(spec + 4, ',');
    if (comma) {
        size_t k = strcspn(comma + 1, " \n");
        if (k >= sizeof opts)
            k = sizeof opts - 1;
        memcpy(opts, comma + 1, k);
        opts[k] = 0;
    }
    int rw = !strcmp(mode, "rw");
    mkdir("/mnt", 0755);
    mkdir(MNT, 0755);
    /* pfsdev=<node> picks another disk (e.g. a USB stick) */
    char *dv = strstr(cmdline, "pfsdev=");
    if (dv)
        sscanf(dv + 7, "%63[^ \n]", dev);
    if (mount(dev, MNT, "pomelofs", rw ? 0 : MS_RDONLY, opts)) {
        printf("t_pfs: FAILED mount: %s\n", strerror(errno));
        return 1;
    }
    if (rw) {
        if (!strstr(cmdline, "nowrite"))
            script();
        if (strstr(cmdline, " seal")) {
            CHECK(ctl(MNT, 8, NULL, 0, NULL, 0, NULL) == 0);
        }
        if (strstr(cmdline, "control"))
            control_test();
        if (strstr(cmdline, "extras"))
            extras_test();
        if (strstr(cmdline, "space"))
            space_test();
    }
    manifest(MNT, "");
    sync();
    if (umount2(MNT, 0)) {
        printf("t_pfs: FAILED umount: %s\n", strerror(errno));
        failures++;
    }
    printf(failures ? "t_pfs: %d check(s) failed\n" : "t_pfs: ok\n", failures);
    return failures != 0;
}
