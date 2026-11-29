/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Partition test.  Kernel command line: parts=<dev>:<fstype>[:ro],...  raw=<dev>
 *
 * Prints /proc/partitions, /proc/partinfo and what it finds on every listed
 * partition (a marker file written by the host); writes a file into each
 * writable mount; hammers the edges of a raw partition.  tools/parts-test.py
 * checks the output and the resulting images.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(c) do { errno = 0; if (!(c)) { printf("t_parts: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, errno, strerror(errno)); failures++; } } while (0)

static void dump(const char *path, const char *tag)
{
    char buf[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("t_parts: FAILED open %s\n", path); failures++; return; }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n"))
        printf("%s %s\n", tag, l);
}

/* every partition must also be reachable through /dev/disk/by-partuuid */
static void byuuid(void)
{
    char buf[8192];
    int fd = open("/proc/partinfo", O_RDONLY);
    if (fd < 0) return;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n")) {
        char name[64], scheme[8], type[64], uuid[64], label[256];
        unsigned long long start, sectors;
        if (sscanf(l, "%63s %7s %llu %llu %63s %63s %255s", name, scheme, &start, &sectors, type, uuid, label) < 7) continue;
        char path[200], dev[80];
        struct stat a, b;
        snprintf(path, sizeof path, "/dev/disk/by-partuuid/%s", uuid);
        snprintf(dev, sizeof dev, "/dev/%s", name);
        int ok = stat(path, &a) == 0 && stat(dev, &b) == 0 && a.st_rdev == b.st_rdev && a.st_size == b.st_size && b.st_size == (off_t)(sectors * 512);
        printf("BYUUID %s %s\n", name, ok ? "ok" : "BAD");
        if (!ok) failures++;
    }
}

static void one(const char *dev, const char *type, int ro)
{
    const char *base = strrchr(dev, '/') + 1;
    char mnt[96], path[160], text[256];
    snprintf(mnt, sizeof mnt, "/mnt/%s", base);
    mkdir("/mnt", 0755);
    mkdir(mnt, 0755);
    if (mount(dev, mnt, type, ro ? MS_RDONLY : 0, NULL)) {
        printf("t_parts: FAILED mount %s as %s: %s\n", dev, type, strerror(errno));
        failures++;
        return;
    }
    snprintf(path, sizeof path, "%s/hello.txt", mnt);
    int fd = open(path, O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    if (n < 0) n = 0;
    text[n] = 0;
    while (n > 0 && text[n - 1] == '\n') text[--n] = 0;
    printf("FILE %s %s\n", base, text);
    if (!ro) {
        snprintf(path, sizeof path, "%s/guest.bin", mnt);
        fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        CHECK(fd >= 0);
        unsigned char blk[4096];
        for (int i = 0; i < 100; i++) {
            for (int j = 0; j < 4096; j++) blk[j] = (unsigned char)(i * 7 + j * 13 + base[strlen(base) - 1]);
            CHECK(write(fd, blk, sizeof blk) == sizeof blk);
        }
        close(fd);
    }
    CHECK(umount2(mnt, 0) == 0);
}

static void raw(const char *dev)
{
    int fd = open(dev, O_RDWR);
    CHECK(fd >= 0);
    if (fd < 0) return;
    struct stat st;
    CHECK(fstat(fd, &st) == 0);
    off_t size = lseek(fd, 0, SEEK_END);
    printf("RAWSIZE %lld\n", (long long)size);
    unsigned char sect[512], back[512];
    memset(sect, 0x5a, sizeof sect);
    /* the first and the last sector of the partition are ours */
    CHECK(pwrite(fd, sect, 512, 0) == 512);
    CHECK(pwrite(fd, sect, 512, size - 512) == 512);
    CHECK(pread(fd, back, 512, size - 512) == 512 && !memcmp(sect, back, 512));
    /* nothing is readable or writable past the end */
    CHECK(pread(fd, back, 512, size) == 0);
    CHECK(pwrite(fd, sect, 512, size) < 0);
    /* a write straddling the end is cut at the end, never spills into the neighbour */
    ssize_t w = pwrite(fd, sect, 512, size - 256);
    CHECK(w == 256 || w < 0);
    close(fd);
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
    dump("/proc/partitions", "PP");
    dump("/proc/partinfo", "PI");
    byuuid();
    char *spec = strstr(cmdline, "parts=");
    if (spec) {
        char list[1024];
        sscanf(spec + 6, "%1023[^ \n]", list);
        for (char *item = strtok(list, ","); item; item = strtok(NULL, ",")) {
            char dev[64], type[16], opt[8] = "";
            if (sscanf(item, "%63[^:]:%15[^:]:%7s", dev, type, opt) >= 2)
                one(dev, type, !strcmp(opt, "ro"));
        }
    }
    spec = strstr(cmdline, "raw=");
    if (spec) {
        char dev[64];
        sscanf(spec + 4, "%63[^ \n]", dev);
        raw(dev);
    }
    sync();
    printf(failures ? "t_parts: %d check(s) failed\n" : "t_parts: ok\n", failures);
    return failures != 0;
}
