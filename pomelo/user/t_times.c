/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* stat() times of files on ext2/3/4 images: what the disk says, not "now".
 *
 * Run as init by tools/times-test.py, which builds the images with e2fsprogs, stamps known
 * times into the inodes with debugfs and passes the expected values as a manifest on a
 * second disk (/dev/vdb, raw text).  Kernel command line: times.mode=
 *   root   the image is the boot disk (the read-only ext2 reader merges it over /)
 *   ro     mounted read-only with mount(2) (times.fs=ext2|ext3|ext4)
 *   rw     mounted read/write: writes, creates, truncate, utimensat and chmod update times,
 *          and the changes survive a remount while untouched files keep their old times.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include "test.h"

struct entry {
    char path[128];
    char type;
    long long as, an, cs, cn, ms, mn;
};

static struct entry ent[64];
static int nent;
static char base[64] = "";

static int load_manifest(void)
{
    static char buf[65536];
    int fd = open("/dev/vdb", O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    for (char *line = strtok(buf, "\n"); line && nent < 64; line = strtok(NULL, "\n")) {
        struct entry *e = &ent[nent];
        if (sscanf(line, "%127s %c %lld %lld %lld %lld %lld %lld", e->path, &e->type, &e->as, &e->an, &e->cs, &e->cn, &e->ms, &e->mn) == 8)
            nent++;
    }
    return nent;
}

static void full(char *out, size_t cap, const char *path)
{
    snprintf(out, cap, "%s%s", base, path);
}

static int same_times(const struct stat *a, const struct stat *b)
{
    return a->st_atim.tv_sec == b->st_atim.tv_sec && a->st_atim.tv_nsec == b->st_atim.tv_nsec &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/* Every manifest entry reports exactly the stamped times. */
static void check_manifest(const char *when)
{
    time_t now = time(NULL);
    for (int i = 0; i < nent; i++) {
        struct entry *e = &ent[i];
        char p[256];
        struct stat st;
        full(p, sizeof p, e->path);
        if (lstat(p, &st) != 0) {
            printf("%s: %s: lstat %s failed: %s\n", t_name, when, p, strerror(errno));
            t_failures++;
            continue;
        }
        int ok = st.st_atim.tv_sec == e->as && st.st_atim.tv_nsec == e->an && st.st_ctim.tv_sec == e->cs &&
                 st.st_ctim.tv_nsec == e->cn && st.st_mtim.tv_sec == e->ms && st.st_mtim.tv_nsec == e->mn;
        if (!ok) {
            printf("%s: %s: %s times a=%lld.%09ld c=%lld.%09ld m=%lld.%09ld, expected a=%lld.%09lld c=%lld.%09lld m=%lld.%09lld\n",
                   t_name, when, p, (long long)st.st_atim.tv_sec, st.st_atim.tv_nsec, (long long)st.st_ctim.tv_sec,
                   st.st_ctim.tv_nsec, (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec, e->as, e->an, e->cs, e->cn, e->ms, e->mn);
            t_failures++;
        }
        /* a stamped time in the past is never reported as recent */
        if (e->ms < (long long)now - 3600 && st.st_mtim.tv_sec >= (long long)now - 3600) {
            printf("%s: %s: %s reports a recent mtime\n", t_name, when, p);
            t_failures++;
        }
        int is_dir = S_ISDIR(st.st_mode), is_reg = S_ISREG(st.st_mode), is_lnk = S_ISLNK(st.st_mode);
        CHECK((e->type == 'd' && is_dir) || (e->type == 'f' && is_reg) || (e->type == 'l' && is_lnk));
    }
}

/* Reading does not touch the times (noatime-like: atime stays what the disk says). */
static void check_reads(void)
{
    for (int i = 0; i < nent; i++) {
        char p[256], buf[8192];
        struct stat before, after;
        full(p, sizeof p, ent[i].path);
        if (ent[i].type == 'l') {
            CHECK(lstat(p, &before) == 0);
            ssize_t n = readlink(p, buf, sizeof buf);
            CHECK(n > 0);
            CHECK(lstat(p, &after) == 0 && same_times(&before, &after));
            continue;
        }
        CHECK(stat(p, &before) == 0);
        if (ent[i].type == 'f') {
            int fd = open(p, O_RDONLY);
            CHECK(fd >= 0);
            if (fd >= 0) {
                while (read(fd, buf, sizeof buf) > 0)
                    ;
                struct stat mid;
                CHECK(fstat(fd, &mid) == 0 && same_times(&before, &mid));
                close(fd);
            }
        } else {
            char dp[256];
            snprintf(dp, sizeof dp, "%s", p);
            CHECK(access(dp, R_OK) == 0);
        }
        CHECK(stat(p, &after) == 0 && same_times(&before, &after));
    }
}

static long long mt(const char *rel)
{
    char p[256];
    struct stat st;
    full(p, sizeof p, rel);
    return lstat(p, &st) == 0 ? (long long)st.st_mtim.tv_sec : -1;
}

static int in_window(long long v, long long lo, long long hi)
{
    return v >= lo && v <= hi;
}

static void rw_checks(const char *fs)
{
    char p[256];
    struct stat st;
    long long t0 = (long long)time(NULL);

    /* create + write: now */
    full(p, sizeof p, "/tt/created");
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "hello", 5) == 5);
    close(fd);
    CHECK(lstat(p, &st) == 0);
    long long t1 = (long long)time(NULL);
    CHECK(in_window(st.st_mtim.tv_sec, t0 - 1, t1 + 1) && in_window(st.st_ctim.tv_sec, t0 - 1, t1 + 1));

    /* write to an old file: mtime and ctime move, atime stays */
    full(p, sizeof p, "/tt/b");
    struct stat b0;
    CHECK(lstat(p, &b0) == 0);
    fd = open(p, O_WRONLY | O_APPEND);
    CHECK(fd >= 0 && write(fd, "more", 4) == 4);
    close(fd);
    CHECK(lstat(p, &st) == 0);
    t1 = (long long)time(NULL);
    CHECK(in_window(st.st_mtim.tv_sec, t0 - 1, t1 + 1) && in_window(st.st_ctim.tv_sec, t0 - 1, t1 + 1));
    CHECK(st.st_atim.tv_sec == b0.st_atim.tv_sec && st.st_atim.tv_nsec == b0.st_atim.tv_nsec);

    /* truncate */
    full(p, sizeof p, "/tt/big");
    CHECK(lstat(p, &b0) == 0);
    CHECK(truncate(p, 10) == 0);
    CHECK(lstat(p, &st) == 0 && st.st_size == 10 && in_window(st.st_mtim.tv_sec, t0 - 1, (long long)time(NULL) + 1));

    /* utimensat: exact values come back */
    full(p, sizeof p, "/tt/d/c");
    struct timespec ts[2] = { { 1000000000, 0 }, { 1100000000, 0 } };
    CHECK(utimensat(AT_FDCWD, p, ts, 0) == 0);
    CHECK(lstat(p, &st) == 0 && st.st_atim.tv_sec == 1000000000 && st.st_mtim.tv_sec == 1100000000);
    CHECK(in_window(st.st_ctim.tv_sec, t0 - 1, (long long)time(NULL) + 1));
    /* UTIME_OMIT leaves one alone */
    struct timespec ts2[2] = { { 0, UTIME_OMIT }, { 1200000000, 0 } };
    CHECK(utimensat(AT_FDCWD, p, ts2, 0) == 0);
    CHECK(lstat(p, &st) == 0 && st.st_atim.tv_sec == 1000000000 && st.st_mtim.tv_sec == 1200000000);

    /* chmod: ctime only */
    full(p, sizeof p, "/tt/a");
    CHECK(lstat(p, &b0) == 0);
    CHECK(chmod(p, 0600) == 0);
    CHECK(lstat(p, &st) == 0 && st.st_mtim.tv_sec == b0.st_mtim.tv_sec && st.st_mtim.tv_nsec == b0.st_mtim.tv_nsec);
    CHECK(in_window(st.st_ctim.tv_sec, t0 - 1, (long long)time(NULL) + 1));

    /* a new directory entry: mkdir has fresh times */
    full(p, sizeof p, "/tt/newdir");
    CHECK(mkdir(p, 0755) == 0 && lstat(p, &st) == 0 && in_window(st.st_mtim.tv_sec, t0 - 1, (long long)time(NULL) + 1));

    /* remount: everything persisted, the untouched entries are still as stamped */
    long long created_m = mt("/tt/created");
    long long b_m = mt("/tt/b");
    sync();
    CHECK(umount("/mnt/img") == 0);
    CHECK(mount("/dev/vda", "/mnt/img", fs, 0, NULL) == 0);
    CHECK(mt("/tt/created") == created_m);
    CHECK(mt("/tt/b") == b_m);
    CHECK(mt("/tt/d/c") == 1200000000);
    for (int i = 0; i < nent; i++) {
        const char *pp = ent[i].path;
        if (!strcmp(pp, "/tt") || !strcmp(pp, "/tt/b") || !strcmp(pp, "/tt/big") || !strcmp(pp, "/tt/d/c") || !strcmp(pp, "/tt/a"))
            continue;
        struct stat s;
        full(p, sizeof p, pp);
        CHECK(lstat(p, &s) == 0 && s.st_mtim.tv_sec == ent[i].ms && s.st_mtim.tv_nsec == ent[i].mn);
    }
}

int main(void)
{
    TEST_INIT("t_times");
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    const char *mode = strstr(cmdline, "times.mode=") ? strstr(cmdline, "times.mode=") + 11 : "root";
    char fs[16] = "ext4";
    if (strstr(cmdline, "times.fs=")) {
        const char *f = strstr(cmdline, "times.fs=") + 9;
        snprintf(fs, sizeof fs, "%.*s", (int)strcspn(f, " \n"), f);
    }
    REQUIRE(load_manifest() > 0);
    printf("%s: mode %.5s fs %s, %d manifest entries\n", t_name, mode, fs, nent);
    int is_root = strncmp(mode, "root", 4) == 0;
    int is_ro = strncmp(mode, "ro ", 3) == 0 || strcmp(mode, "ro") == 0 || strncmp(mode, "ro\n", 3) == 0;
    int is_rw = strncmp(mode, "rw", 2) == 0;
    if (!is_root) {
        mkdir("/mnt", 0755);
        mkdir("/mnt/img", 0755);
        unsigned long flags = is_ro ? MS_RDONLY : 0;
        REQUIRE(mount("/dev/vda", "/mnt/img", fs, flags, NULL) == 0);
        snprintf(base, sizeof base, "/mnt/img");
    }
    check_manifest("first look");
    check_reads();
    check_manifest("after reading");
    if (is_ro) {
        char p[256];
        full(p, sizeof p, "/tt/b");
        CHECK(open(p, O_WRONLY) == -1 && errno == EROFS);
        CHECK(utimensat(AT_FDCWD, p, NULL, 0) == -1);
        check_manifest("after refused writes");
    } else if (is_rw) {
        rw_checks(fs);
    }
    TEST_DONE();
}
