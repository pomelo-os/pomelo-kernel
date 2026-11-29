/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* FAT file system test.  Kernel command line: fat=<ro|rw>,<device>[,<type>]
 *
 * Mounts the volume, optionally performs a scripted series of changes, prints a
 * manifest of the whole tree (size and FNV-1a hash of every file), unmounts.
 * The host compares that manifest with what it finds on the image afterwards
 * (see tools/fat-test.py) and runs fsck.vfat on it.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define MNT "/mnt/fat"
static int failures;
#define CHECK(c) do { errno = 0; if (!(c)) { printf("t_fat: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, errno, strerror(errno)); failures++; } } while (0)

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

static unsigned char pattern(unsigned seed, uint64_t off) { return (unsigned char)((seed * 131u + off * 7u + (off >> 8)) & 0xff); }

static void put(int fd, unsigned seed, uint64_t from, size_t len)
{
    unsigned char buf[7777];
    while (len) {
        size_t n = len < sizeof buf ? len : sizeof buf;
        for (size_t i = 0; i < n; i++)
            buf[i] = pattern(seed, from + i);
        if (pwrite(fd, buf, n, (off_t)from) != (ssize_t)n) {
            printf("t_fat: FAILED pwrite at %llu (errno %d)\n", (unsigned long long)from, errno);
            failures++;
            return;
        }
        from += n;
        len -= n;
    }
}

static int make_file(const char *path, unsigned seed, size_t size)
{
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd < 0)
        return -1;
    put(fd, seed, 0, size);
    close(fd);
    return 0;
}

static int verify(const char *path, unsigned seed, size_t size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    struct stat st;
    int ok = fstat(fd, &st) == 0 && (size_t)st.st_size == size;
    unsigned char buf[5000];
    for (size_t off = 0; ok && off < size; off += sizeof buf) {
        size_t n = size - off < sizeof buf ? size - off : sizeof buf;
        ok = pread(fd, buf, n, (off_t)off) == (ssize_t)n;
        for (size_t i = 0; ok && i < n; i++)
            ok = buf[i] == pattern(seed, off + i);
    }
    close(fd);
    return ok;
}

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void manifest(const char *dir, const char *rel)
{
    DIR *d = opendir(dir);
    if (!d) {
        printf("t_fat: FAILED opendir %s\n", dir);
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
        if (stat(full, &st)) {
            printf("t_fat: FAILED stat %s\n", full);
            failures++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            printf("MANIFEST D %s\n", r);
            manifest(full, r);
        } else {
            uint64_t h = 0xcbf29ce484222325ULL;
            int fd = open(full, O_RDONLY);
            unsigned char buf[8192];
            ssize_t got;
            while (fd >= 0 && (got = read(fd, buf, sizeof buf)) > 0)
                h = fnv(h, buf, (size_t)got);
            if (fd >= 0)
                close(fd);
            printf("MANIFEST F %lld %016llx %s\n", (long long)st.st_size, (unsigned long long)h, r);
        }
        free(names[i]);
    }
}

static void script(void)
{
    char big[16 * 1024];
    (void)big;
    CHECK(mkdir(MNT "/A", 0755) == 0);
    CHECK(mkdir(MNT "/A/Sub dir With Spaces", 0755) == 0);
    CHECK(mkdir(MNT "/B", 0755) == 0);
    CHECK(mkdir(MNT "/A", 0755) == -1 && errno == EEXIST);
    CHECK(mkdir(MNT "/a", 0755) == -1 && errno == EEXIST);          /* same name in FAT */

    /* Names: 8.3, mixed case, long, unicode, dots, maximum length. */
    CHECK(make_file(MNT "/short.txt", 1, 5) == 0);
    CHECK(make_file(MNT "/short.TXT", 1, 5) == -1 && errno == EEXIST);
    CHECK(make_file(MNT "/UPPER.TXT", 2, 100) == 0);
    CHECK(make_file(MNT "/Mixed Case Long File Name.txt", 3, 4097) == 0);
    CHECK(make_file(MNT "/\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\xe3\x81\xae\xe3\x83\x95\xe3\x82\xa1\xe3\x82\xa4\xe3\x83\xab.dat", 4, 100000) == 0);
    CHECK(make_file(MNT "/x", 5, 0) == 0);
    CHECK(make_file(MNT "/.hidden", 6, 33) == 0);
    CHECK(make_file(MNT "/a.b.c.d", 7, 700) == 0);
    CHECK(make_file(MNT "/trailing.dot.", 8, 1) == -1 && errno == EINVAL);
    CHECK(make_file(MNT "/bad:name", 8, 1) == -1 && errno == EINVAL);
    CHECK(make_file(MNT "/has*star", 8, 1) == -1);
    char longname[300];
    memset(longname, 'n', 255);
    longname[255] = 0;
    char path[400];
    snprintf(path, sizeof path, MNT "/%s", longname);
    CHECK(make_file(path, 9, 123) == 0);
    memset(longname, 'm', 256);
    longname[256] = 0;
    snprintf(path, sizeof path, MNT "/%s", longname);
    CHECK(make_file(path, 9, 1) == -1 && errno == ENAMETOOLONG);
    CHECK(make_file(MNT "/A/Sub dir With Spaces/inner file.bin", 10, 50000) == 0);

    /* Lots of files in one directory: forces the directory to grow. */
    for (int i = 0; i < 300; i++) {
        snprintf(path, sizeof path, MNT "/B/file number %03d with a long name.txt", i);
        if (make_file(path, 100 + (unsigned)i, (size_t)(i * 13)) != 0) {
            printf("t_fat: FAILED creating %s (errno %d)\n", path, errno);
            failures++;
            break;
        }
    }

    /* A multi-megabyte file written in odd pieces, a sparse file, rewrites, resizes. */
    int fd = open(MNT "/big.bin", O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0);
    put(fd, 20, 0, 3 * 1024 * 1024 + 123);
    put(fd, 21, 1000000, 40000);                                   /* overwrite in the middle */
    close(fd);
    fd = open(MNT "/sparse.bin", O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0 && pwrite(fd, "tail-data", 9, 1 << 20) == 9);
    close(fd);
    {
        fd = open(MNT "/sparse.bin", O_RDONLY);
        unsigned char z[4096];
        int ok = fd >= 0;
        for (off_t off = 0; ok && off < (1 << 20); off += sizeof z)
            ok = pread(fd, z, sizeof z, off) == (ssize_t)sizeof z && z[0] == 0 && z[4095] == 0 && !memcmp(z, z + 1, 4095);
        CHECK(ok);
        close(fd);
    }
    fd = open(MNT "/resize.bin", O_CREAT | O_RDWR, 0644);
    put(fd, 30, 0, 50000);
    CHECK(ftruncate(fd, 5000) == 0);
    CHECK(ftruncate(fd, 20000) == 0);                              /* 5000..20000 must read as zero */
    close(fd);
    {
        fd = open(MNT "/resize.bin", O_RDONLY);
        unsigned char b[20000];
        CHECK(fd >= 0 && pread(fd, b, sizeof b, 0) == (ssize_t)sizeof b);
        int ok = 1;
        for (int i = 0; i < 5000; i++)
            ok &= b[i] == pattern(30, (uint64_t)i);
        for (int i = 5000; i < 20000; i++)
            ok &= b[i] == 0;
        CHECK(ok);
        close(fd);
    }

    /* Renames. */
    CHECK(rename(MNT "/short.txt", MNT "/Renamed To A Much Longer Name.txt") == 0);
    CHECK(rename(MNT "/UPPER.TXT", MNT "/B/moved.txt") == 0);
    CHECK(rename(MNT "/A/Sub dir With Spaces", MNT "/B/Sub moved") == 0);
    CHECK(verify(MNT "/B/Sub moved/inner file.bin", 10, 50000));
    CHECK(make_file(MNT "/victim.txt", 40, 3000) == 0);
    CHECK(make_file(MNT "/winner.txt", 41, 6000) == 0);
    CHECK(rename(MNT "/winner.txt", MNT "/victim.txt") == 0);       /* replaces */
    CHECK(verify(MNT "/victim.txt", 41, 6000));
    CHECK(rename(MNT "/x", MNT "/X") == 0);                         /* case-only change */

    /* Removal; an open file survives its unlink. */
    CHECK(rmdir(MNT "/B") == -1 && errno == ENOTEMPTY);
    CHECK(unlink(MNT "/a.b.c.d") == 0 && access(MNT "/a.b.c.d", F_OK) == -1);
    CHECK(make_file(MNT "/doomed.bin", 50, 20000) == 0);
    fd = open(MNT "/doomed.bin", O_RDONLY);
    CHECK(fd >= 0 && unlink(MNT "/doomed.bin") == 0);
    unsigned char c[100];
    CHECK(pread(fd, c, 100, 15000) == 100 && c[0] == pattern(50, 15000));
    close(fd);
    CHECK(mkdir(MNT "/empty", 0755) == 0 && rmdir(MNT "/empty") == 0);
    CHECK(symlink("x", MNT "/link") == -1);                         /* FAT has no symlinks */
    CHECK(link(MNT "/X", MNT "/hard") == -1);

    CHECK(chmod(MNT "/.hidden", 0444) == 0);
    struct stat st;
    CHECK(stat(MNT "/.hidden", &st) == 0 && (st.st_mode & 0222) == 0);
    for (int i = 0; i < 300; i += 2) {                              /* leave holes in the directory */
        snprintf(path, sizeof path, MNT "/B/file number %03d with a long name.txt", i);
        CHECK(unlink(path) == 0);
    }
    CHECK(make_file(MNT "/B/fills the gap.txt", 60, 10) == 0);

    /* Content checks on what is still there. */
    CHECK(verify(MNT "/Mixed Case Long File Name.txt", 3, 4097));
    CHECK(verify(MNT "/big.bin", 20, 3 * 1024 * 1024 + 123) == 0);  /* overwritten in the middle: differs from seed 20 */
    CHECK(verify(MNT "/B/moved.txt", 2, 100));
    snprintf(path, sizeof path, MNT "/B/file number %03d with a long name.txt", 299);
    CHECK(verify(path, 100 + 299, 299 * 13));
}

static void space_test(void)
{
    struct statfs a, b;
    sync();                                  /* allocation is delayed until write-back */
    CHECK(statfs(MNT, &a) == 0 && a.f_bfree > 0);
    int fd = open(MNT "/fill.bin", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    char buf[65536];
    memset(buf, 0xa5, sizeof buf);
    long long total = 0;
    ssize_t n;
    while ((n = write(fd, buf, sizeof buf)) > 0)
        total += n;
    int write_errno = errno;
    CHECK(n == -1 && write_errno == ENOSPC);
    close(fd);
    printf("t_fat: wrote %lld bytes before the disk filled up\n", total);
    CHECK(unlink(MNT "/fill.bin") == 0);
    sync();
    CHECK(statfs(MNT, &b) == 0 && b.f_bfree == a.f_bfree);          /* everything came back */
    /* and the volume is usable again */
    CHECK(make_file(MNT "/after-full.txt", 70, 1234) == 0 && verify(MNT "/after-full.txt", 70, 1234));
}

int main(void)
{
    char cmdline[2048] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *spec = strstr(cmdline, "fat=");
    char mode[8] = "", dev[64] = "/dev/vda", type[16] = "vfat";
    if (!spec || sscanf(spec + 4, "%7[^, \n],%63[^, \n],%15[^, \n]", mode, dev, type) < 1) {
        printf("t_fat: no fat=<ro|rw>,<device> on the kernel command line\n");
        return 1;
    }
    int rw = !strcmp(mode, "rw");
    mkdir("/mnt", 0755);
    mkdir(MNT, 0755);
    if (mount(dev, MNT, type, rw ? 0 : MS_RDONLY, NULL)) {
        printf("t_fat: FAILED mount %s: %s\n", dev, strerror(errno));
        return 1;
    }
    if (rw) {
        script();
        if (strstr(cmdline, "space"))
            space_test();
    }
    manifest(MNT, "");
    sync();
    if (umount2(MNT, 0)) {
        printf("t_fat: FAILED umount: %s\n", strerror(errno));
        failures++;
    }
    printf(failures ? "t_fat: %d check(s) failed\n" : "t_fat: ok\n", failures);
    return failures != 0;
}
