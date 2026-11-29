/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Mount-and-list probe for the file systems added after FAT/ext4 (exFAT, NTFS, auto-detection).
 * Kernel command line: fs2=<device>,<type|auto>[,ro]
 *
 * Mounts, prints "MOUNT ok <type from /proc/mounts>" or "MOUNT fail <errno>", walks the
 * tree printing the same manifest as t_fat.c (read errors are reported, not fatal), and
 * unmounts.  Used for hostile images: the only requirement is that nothing hangs or panics.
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
#include <time.h>
#include <unistd.h>

#define MNT "/mnt/fs2"
static int budget = 20000; /* entries printed at most: hostile images can be endless trees */

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void walk(const char *dir, const char *rel, int depth)
{
    DIR *d = opendir(dir);
    if (!d) { printf("WALKERR opendir %s %d\n", rel, errno); return; }
    char **names = malloc(sizeof(char *) * 8192);
    int n = 0;
    struct dirent *e;
    while (names && (e = readdir(d)) && n < 8192)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            names[n++] = strdup(e->d_name);
    closedir(d);
    if (!names) return;
    qsort(names, (size_t)n, sizeof *names, by_name);
    for (int i = 0; i < n && budget > 0; i++, budget--) {
        char full[2048], r[2048];
        snprintf(full, sizeof full, "%s/%s", dir, names[i]);
        snprintf(r, sizeof r, "%s/%s", rel, names[i]);
        struct stat st;
        if (lstat(full, &st)) { printf("WALKERR stat %s %d\n", r, errno); continue; }
        if (S_ISDIR(st.st_mode)) {
            printf("MANIFEST D %s\n", r);
            if (depth < 40) walk(full, r, depth + 1);
        } else if (S_ISLNK(st.st_mode)) {
            char t[512];
            ssize_t k = readlink(full, t, sizeof t - 1);
            if (k < 0) k = 0;
            t[k] = 0;
            printf("MANIFEST L %s -> %s\n", r, t);
        } else {
            uint64_t h = 0xcbf29ce484222325ULL;
            int fd = open(full, O_RDONLY);
            unsigned char buf[8192];
            ssize_t got = 0;
            int err = 0;
            while (fd >= 0 && (got = read(fd, buf, sizeof buf)) > 0)
                h = fnv(h, buf, (size_t)got);
            if (fd < 0 || got < 0) err = errno;
            if (fd >= 0) close(fd);
            if (err) printf("WALKERR read %s %d\n", r, err);
            else printf("MANIFEST F %lld %016llx %s\n", (long long)st.st_size, (unsigned long long)h, r);
        }
    }
    for (int i = 0; i < n; i++) free(names[i]);
    free(names);
}

/* Modify whatever is there; every error is acceptable, hanging or crashing is not. */
static void churn(void)
{
    char p[300], q[300];
    mkdir(MNT "/churn", 0755);
    for (int i = 0; i < 40; i++) {
        snprintf(p, sizeof p, MNT "/churn/file-%d-with-a-name.txt", i);
        int fd = open(p, O_CREAT | O_RDWR, 0644);
        if (fd < 0) continue;
        char buf[4096];
        memset(buf, i, sizeof buf);
        for (int k = 0; k < i % 7 * 3; k++)
            if (write(fd, buf, sizeof buf) < 0) break;
        if (i % 5 == 0) ftruncate(fd, 777);
        close(fd);
        if (i % 3 == 0) { snprintf(q, sizeof q, MNT "/churn/renamed-%d", i); rename(p, q); }
        if (i % 4 == 0) unlink(p);
    }
    DIR *d = opendir(MNT);
    struct dirent *e;
    int n = 0;
    while (d && (e = readdir(d)) && n < 30) {
        if (e->d_name[0] == '.' || !strcmp(e->d_name, "churn")) continue;
        snprintf(p, sizeof p, MNT "/%s", e->d_name);
        snprintf(q, sizeof q, MNT "/moved-%d", n++);
        if (n % 3 == 0) rename(p, q); else if (n % 3 == 1) { if (unlink(p)) rmdir(p); } else truncate(p, 100);
    }
    if (d) closedir(d);
    sync();
}

static void dump(const char *path, const char *tag)
{
    char buf[8192];
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("%s unreadable %d\n", tag, errno); return; }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n"))
        printf("%s %s\n", tag, l);
}

/* fs2probe=<dev>,<dev>...: what /proc/fsprobe says, and what mount(NULL type) and "auto" make of each. */
static int probe_mode(char *list)
{
    dump("/proc/fsprobe", "PROBE");
    dump("/proc/filesystems", "FSLIST");
    mkdir("/mnt", 0755);
    mkdir(MNT, 0755);
    for (char *dev = strtok(list, ","); dev; dev = strtok(NULL, ",")) {
        for (int pass = 0; pass < 2; pass++) {
            int r = mount(dev, MNT, pass ? "auto" : NULL, MS_RDONLY, NULL);
            int e = errno;
            char mounts[4096] = "", fstype[32] = "?";
            if (!r) {
                int fd = open("/proc/mounts", O_RDONLY);
                if (fd >= 0) { ssize_t n = read(fd, mounts, sizeof mounts - 1); mounts[n > 0 ? n : 0] = 0; close(fd); }
                char *line = strstr(mounts, MNT);
                if (line) sscanf(line + strlen(MNT), " %31s", fstype);
                umount2(MNT, 0);
                printf("AUTO %s %s ok %s\n", pass ? "auto" : "null", dev, fstype);
            } else {
                printf("AUTO %s %s fail %d\n", pass ? "auto" : "null", dev, e);
            }
        }
    }
    printf("t_fs2: done\n");
    return 0;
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
    char *pr = strstr(cmdline, "fs2probe=");
    if (pr) {
        char list[512];
        sscanf(pr + 9, "%511[^ \n]", list);
        return probe_mode(list);
    }
    char *spec = strstr(cmdline, "fs2=");
    char dev[64] = "/dev/vda", type[16] = "auto", opt[8] = "";
    if (!spec || sscanf(spec + 4, "%63[^, \n],%15[^, \n],%7[^, \n]", dev, type, opt) < 2) {
        printf("t_fs2: no fs2=<dev>,<type> on the kernel command line\n");
        return 1;
    }
    mkdir("/mnt", 0755);
    mkdir(MNT, 0755);
    if (mount(dev, MNT, !strcmp(type, "auto") ? NULL : type, !strcmp(opt, "ro") ? MS_RDONLY : 0, NULL)) {
        printf("MOUNT fail %d\n", errno);
        return 0;
    }
    char mounts[4096] = "";
    fd = open("/proc/mounts", O_RDONLY);
    if (fd >= 0) { ssize_t n = read(fd, mounts, sizeof mounts - 1); mounts[n > 0 ? n : 0] = 0; close(fd); }
    char *line = strstr(mounts, MNT);
    char fstype[32] = "?";
    if (line) sscanf(line + strlen(MNT), " %31s", fstype);
    struct statfs sf;
    if (statfs(MNT, &sf) == 0)
        printf("STATFS magic=%lx bsize=%ld blocks=%llu bfree=%llu\n", (long)sf.f_type, (long)sf.f_bsize, (unsigned long long)sf.f_blocks, (unsigned long long)sf.f_bfree);
    printf("MOUNT ok %s\n", fstype);
    if (!strcmp(opt, "bench")) {
        /* cold sequential read of /bench.bin, 1 MiB at a time */
        struct timespec a, b;
        static char buf[1 << 20];
        long long total = 0;
        int f = open(MNT "/bench.bin", O_RDONLY);
        clock_gettime(CLOCK_MONOTONIC, &a);
        ssize_t n;
        while (f >= 0 && (n = read(f, buf, sizeof buf)) > 0) total += n;
        clock_gettime(CLOCK_MONOTONIC, &b);
        double t = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
        printf("BENCH read %lld bytes %.3f s %.1f MiB/s\n", total, t, total / t / 1048576.0);
        umount2(MNT, 0);
        printf("t_fs2: done\n");
        return 0;
    }
    walk(MNT, "", 0);
    if (strcmp(opt, "churn")) {
        int w = open(MNT "/pomelo-write-test", O_CREAT | O_WRONLY, 0644);
        printf("WRITETEST %d\n", w < 0 ? errno : 0);
        if (w >= 0) { close(w); unlink(MNT "/pomelo-write-test"); }
    }
    if (!strcmp(opt, "churn")) {
        churn();
        printf("CHURN done\n");
        budget = 20000;
        walk(MNT, "", 0);
    }
    sync();
    if (umount2(MNT, 0)) printf("UMOUNT fail %d\n", errno);
    printf("t_fs2: done\n");
    return 0;
}
