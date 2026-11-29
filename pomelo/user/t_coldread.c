/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Cold sequential read benchmark: init=/bin/t_coldread with a disk that holds
 * /cold/f0 .. /cold/f3 (see tools/mkcold.sh).  Each file is read once, cold:
 * f0 with 4 KiB read(), f1 with 64 KiB, f2 with 1 MiB, f3 through mmap page
 * faults.  Prints MB/s and the virtio-blk request count (from sysfs stat).
 * Works on Linux too (disk mounted on /). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static long reqs(void)
{
    char b[128] = "";
    int fd = open("/sys/block/vda/stat", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    return n > 0 ? atol(b) : -1;
}

static void report(const char *what, double s, uint64_t bytes, long r0, uint64_t sum)
{
    long r1 = reqs();
    printf("coldread: %-10s %8.1f MB/s  %.3f s  %ld requests  (%lu KiB/req)  sum=%llx\n", what, bytes / s / 1e6, s,
           r1 - r0, r1 > r0 ? (unsigned long)(bytes / 1024 / (r1 - r0)) : 0UL, (unsigned long long)sum);
}

static int do_read(const char *path, size_t bs)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("coldread: cannot open %s\n", path); return 1; }
    char *buf = malloc(bs);
    long r0 = reqs();
    double t0 = now();
    uint64_t total = 0, sum = 0;
    ssize_t n;
    while ((n = read(fd, buf, bs)) > 0) {
        total += n;
        sum += (unsigned char)buf[0] + (unsigned char)buf[n - 1];
    }
    double t = now() - t0;
    char name[32];
    snprintf(name, sizeof name, "read %zuK", bs / 1024);
    report(name, t, total, r0, sum);
    close(fd);
    free(buf);
    return 0;
}

static int do_mmap(const char *path)
{
    int fd = open(path, O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) { printf("coldread: cannot open %s\n", path); return 1; }
    unsigned char *p = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) { printf("coldread: mmap failed\n"); return 1; }
    long r0 = reqs();
    double t0 = now();
    uint64_t sum = 0;
    for (off_t i = 0; i < st.st_size; i += 4096) sum += p[i];
    report("mmap", now() - t0, st.st_size, r0, sum);
    munmap(p, st.st_size);
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    const char *dir = argc > 1 ? argv[1] : "/cold";
    char path[128];
    int rc = 0;
    /* cr.file=PATH [cr.bs=BYTES]: read just that file cold (read() or, with cr.bs=0, mmap), twice */
    char cl[1024] = "";
    int cf = open("/proc/cmdline", O_RDONLY);
    if (cf >= 0) { ssize_t n = read(cf, cl, sizeof cl - 1); if (n > 0) cl[n] = 0; close(cf); }
    /* cr.mount=FSTYPE: with rootdisk=none, mount /dev/vda read-only on /mnt/cr first (files at /mnt/cr/cold/...) */
    char *mp = strstr(cl, "cr.mount=");
    if (mp) {
        char fst[16] = "ext2";
        sscanf(mp + 9, "%15s", fst);
        mkdir("/mnt", 0755); mkdir("/mnt/cr", 0755);
        if (mount("/dev/vda", "/mnt/cr", fst, MS_RDONLY, NULL)) { perror("coldread: mount"); return 1; }
        if (!strstr(cl, "cr.file=")) dir = "/mnt/cr/cold";
    }
    char *fp = strstr(cl, "cr.file=");
    if (fp) {
        char file[256];
        sscanf(fp + 8, "%255s", file);
        char *bp = strstr(cl, "cr.bs=");
        long bs = bp ? atol(bp + 6) : 1 << 20;
        for (int pass = 0; pass < 2; pass++) rc |= bs ? do_read(file, bs) : do_mmap(file);
        printf("coldread: done\n");
        return rc;
    }
    for (int i = 0; i < 4; i++) {
        snprintf(path, sizeof path, "%s/f%d", dir, i);
        if (i == 0) rc |= do_read(path, 4096);
        if (i == 1) rc |= do_read(path, 65536);
        if (i == 2) rc |= do_read(path, 1 << 20);
        if (i == 3) rc |= do_mmap(path);
    }
    /* warm re-read of f2 */
    snprintf(path, sizeof path, "%s/f2", dir);
    rc |= do_read(path, 1 << 20);
    printf("coldread: done\n");
    return rc;
}
