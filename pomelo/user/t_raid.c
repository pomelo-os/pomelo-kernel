/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Software RAID test, driven by tools/raid-test.py through the kernel command line:
 *   raid.mode=read|write|fs   raid.devs=md0,md1   raid.chunk=<bytes> raid.stripe=<bytes>
 *   raid.fs=<fstype>          (fs mode: mount /dev/<dev>, check, change, unmount)
 * Everything the host must compare is printed as one line (MD ..., WROTE ..., FS ...);
 * the host recomputes the expected bytes with its own model of the md layouts. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(c) do { if (!(c)) { printf("t_raid: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, errno, strerror(errno)); failures++; } } while (0)

/* zlib-compatible CRC-32 (the host has zlib.crc32): `c` is the running value, start with 0. */
static uint32_t crc32_update(uint32_t c, const unsigned char *p, size_t n)
{
    static uint32_t tab[256];
    if (!tab[1]) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t v = i;
            for (int k = 0; k < 8; k++)
                v = v & 1 ? 0xedb88320u ^ (v >> 1) : v >> 1;
            tab[i] = v;
        }
    }
    c = ~c;
    for (size_t i = 0; i < n; i++)
        c = tab[(c ^ p[i]) & 0xff] ^ (c >> 8);
    return ~c;
}

/* The pattern table: tools/mdmodel.py builds the same one. */
#define PERIOD 65521
static unsigned char table[PERIOD];
static void make_table(void)
{
    uint32_t x = 0x1234abcdu;
    for (int i = 0; i < PERIOD; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        table[i] = (unsigned char)(x >> 11);
    }
}
static void fill(unsigned char *buf, size_t n, unsigned seed)
{
    size_t at = ((size_t)seed * 7919) % PERIOD;
    for (size_t i = 0; i < n; i++) {
        buf[i] = table[at];
        if (++at == PERIOD)
            at = 0;
    }
}

static char cmdline[2048];
static const char *arg(const char *key, char *out, size_t cap)
{
    char *p = strstr(cmdline, key);
    if (!p)
        return NULL;
    p += strlen(key);
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\n' && i + 1 < cap) {
        out[i] = p[i];
        i++;
    }
    out[i] = 0;
    return out;
}

static void do_read(const char *name)
{
    char path[64];
    snprintf(path, sizeof path, "/dev/%s", name);
    int d = open(path, O_RDONLY);
    if (d < 0) {
        printf("MDOPEN %s errno %d\n", name, errno);
        failures++;
        return;
    }
    off_t size = lseek(d, 0, SEEK_END);
    /* pass 1: aligned 64 KiB reads; a failing block is reported and skipped */
    static unsigned char buf[1 << 16];
    uint32_t h = 0;
    long errors = 0;
    for (off_t at = 0; at < size; at += sizeof buf) {
        size_t want = size - at < (off_t)sizeof buf ? (size_t)(size - at) : sizeof buf;
        ssize_t n = pread(d, buf, want, at);
        if (n != (ssize_t)want) {
            if (errors++ < 8)
                printf("READERR %s %lld errno %d\n", name, (long long)at, errno);
            continue;
        }
        h = crc32_update(h, buf, want);
    }
    printf("MD %s %lld %08x errors %ld\n", name, (long long)size, h, errors);
    /* pass 2: odd-sized reads starting at an odd offset (sub-sector alignment) */
    h = 0;
    long done = 0;
    errors = 0;
    for (off_t at = 1; at < size;) {
        size_t want = 4093;
        if ((off_t)want > size - at)
            want = (size_t)(size - at);
        ssize_t n = pread(d, buf, want, at);
        if (n != (ssize_t)want) {
            errors++;
            at += want;
            continue;
        }
        h = crc32_update(h, buf, want);
        done += want;
        at += want;
    }
    printf("MD2 %s %lld %08x errors %ld\n", name, (long long)size, h, errors);
    close(d);
}

static void do_write(const char *name, long long chunk, long long stripe)
{
    char path[64];
    snprintf(path, sizeof path, "/dev/%s", name);
    int d = open(path, O_RDWR);
    if (d < 0) {
        printf("MDOPEN %s errno %d\n", name, errno);
        return;
    }
    long long size = lseek(d, 0, SEEK_END);
    /* Offsets chosen around chunk and stripe boundaries; later writes overlap earlier ones. */
    long long plan[][2] = {
        {3, 5}, {chunk - 7, 14}, {chunk + 100, chunk * 2 + 50}, {stripe - 3, 11}, {stripe, stripe},
        {stripe * 2, stripe * 3}, {stripe * 5 + chunk / 2, stripe + chunk}, {chunk, 1}, {stripe * 2 + 4096, 1000},
        {size / 2 + 1, 12345}, {size - 512, 512}, {size - 1000, 600}, {512, 512}, {stripe * 4 - 1, 2},
        {stripe * 7, stripe * 2 + 4096},
    };
    static unsigned char buf[1 << 21];
    int ok = 1;
    for (unsigned i = 0; i < sizeof plan / sizeof plan[0]; i++) {
        long long off = plan[i][0], len = plan[i][1];
        if (off < 0 || len <= 0 || off + len > size || len > (long long)sizeof buf)
            continue;
        unsigned seed = i + 1;
        fill(buf, (size_t)len, seed);
        /* the kernel takes at most 64 KiB per call: carry on after a short write */
        ssize_t n = 0, r = 0;
        errno = 0;
        while (n < len && (r = pwrite(d, buf + n, (size_t)(len - n), off + n)) > 0)
            n += r;
        int e = n == len ? 0 : errno;
        if (n == 0 && r < 0)
            n = -1;
        printf("WROTE %s %lld %lld %u result %zd errno %d\n", name, off, len, seed, n, e);
        if (n != len)
            ok = 0;
    }
    /* pseudo-random writes, many of them straddling chunk or stripe boundaries */
    uint32_t x = 0x9e3779b9u;
    for (unsigned i = 0; i < 40; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        long long off = (long long)(x % (uint64_t)size);
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        long long len = 1 + (long long)(x % 70000);
        if (i % 3 == 0 && stripe > 0)
            off = off / stripe * stripe - (long long)(x % 200);   /* just before a stripe boundary */
        else if (i % 3 == 1 && chunk > 0)
            off = off / chunk * chunk + chunk - (long long)(x % 100) - 1;
        if (off < 0)
            off = 0;
        if (off + len > size)
            len = size - off;
        unsigned seed = 100 + i;
        fill(buf, (size_t)len, seed);
        ssize_t n = 0, r = 0;
        errno = 0;
        while (n < len && (r = pwrite(d, buf + n, (size_t)(len - n), off + n)) > 0)
            n += r;
        int e = n == len ? 0 : errno;
        if (n == 0 && r < 0)
            n = -1;
        printf("WROTE %s %lld %lld %u result %zd errno %d\n", name, off, len, seed, n, e);
        if (n != len)
            ok = 0;
    }
    int f = fsync(d);
    printf("FSYNC %s %d\n", name, f == 0 ? 0 : errno);
    /* reading back what was just written (through the array) is the host's business too */
    close(d);
    if (!ok)
        printf("t_raid: some writes were refused\n");
}

static void do_fs(const char *name, const char *type)
{
    char path[64];
    snprintf(path, sizeof path, "/dev/%s", name);
    mkdir("/mnt", 0755);
    mkdir("/mnt/x", 0755);
    int r = mount(path, "/mnt/x", type, 0, "");
    printf("FSMOUNT %s %s %d errno %d\n", name, type, r, r ? errno : 0);
    if (r) {
        failures++;
        return;
    }
    /* the host put /seed.bin in the file system: print its size and hash */
    int fd = open("/mnt/x/seed.bin", O_RDONLY);
    CHECK(fd >= 0);
    if (fd >= 0) {
        static unsigned char buf[1 << 16];
        uint32_t h = 0;
        long long total = 0;
        ssize_t n;
        while ((n = read(fd, buf, sizeof buf)) > 0) {
            h = crc32_update(h, buf, (size_t)n);
            total += n;
        }
        printf("FSREAD seed.bin %lld %08x\n", total, h);
        close(fd);
    }
    /* change things: a new file with the test pattern, a directory, a rename, a removal */
    CHECK(mkdir("/mnt/x/newdir", 0755) == 0);
    fd = open("/mnt/x/new.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    if (fd >= 0) {
        static unsigned char buf[100000];
        long long total = 0;
        for (int i = 0; i < 9; i++) {
            fill(buf, sizeof buf, 100 + i);
            CHECK(write(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
            total += sizeof buf;
        }
        CHECK(fsync(fd) == 0);
        close(fd);
        printf("FSWROTE new.bin %lld\n", total);
    }
    CHECK(rename("/mnt/x/other.bin", "/mnt/x/renamed.bin") == 0);
    CHECK(unlink("/mnt/x/doomed.bin") == 0);
    sync();
    CHECK(umount("/mnt/x") == 0);
    printf("FSDONE %s\n", name);
}

/* A read-only (degraded or unclean) array: a read-write mount may be refused or may succeed,
 * either way a read-only mount must work and show the data. */
static void do_fsro(const char *name, const char *type)
{
    char path[64];
    snprintf(path, sizeof path, "/dev/%s", name);
    mkdir("/mnt", 0755);
    mkdir("/mnt/x", 0755);
    int r = mount(path, "/mnt/x", type, 0, "");
    printf("FSMOUNT-RW %s %s %d errno %d\n", name, type, r, r ? errno : 0);
    if (r == 0) {
        int fd = open("/mnt/x/probe.bin", O_WRONLY | O_CREAT, 0644);
        printf("FSCREATE %s %d errno %d\n", name, fd, fd < 0 ? errno : 0);
        if (fd >= 0)
            close(fd);
        umount("/mnt/x");
    }
    r = mount(path, "/mnt/x", type, MS_RDONLY, "");
    printf("FSMOUNT-RO %s %s %d errno %d\n", name, type, r, r ? errno : 0);
    if (r) {
        failures++;
        return;
    }
    int fd = open("/mnt/x/seed.bin", O_RDONLY);
    CHECK(fd >= 0);
    if (fd >= 0) {
        static unsigned char buf[1 << 16];
        uint32_t h = 0;
        long long total = 0;
        ssize_t n;
        while ((n = read(fd, buf, sizeof buf)) > 0) {
            h = crc32_update(h, buf, (size_t)n);
            total += n;
        }
        printf("FSREAD seed.bin %lld %08x\n", total, h);
        close(fd);
    }
    CHECK(umount("/mnt/x") == 0);
}

/* A RAID member must not be mountable by itself: expect EBUSY. */
static void do_mountfail(const char *name, const char *type)
{
    char path[64];
    snprintf(path, sizeof path, "/dev/%s", name);
    mkdir("/mnt", 0755);
    mkdir("/mnt/y", 0755);
    int r = mount(path, "/mnt/y", type, MS_RDONLY, "");
    printf("MOUNTFAIL %s %s result %d errno %d\n", name, type, r, r ? errno : 0);
    if (r == 0)
        umount("/mnt/y");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    make_table();
    char mode[128] = "read", devs[256] = "md0", num[32], type[32] = "ext4";
    arg("raid.mode=", mode, sizeof mode);
    arg("raid.devs=", devs, sizeof devs);
    arg("raid.fs=", type, sizeof type);
    long long chunk = 65536, stripe = 65536;
    if (arg("raid.chunk=", num, sizeof num))
        chunk = atoll(num);
    if (arg("raid.stripe=", num, sizeof num))
        stripe = atoll(num);
    /* raid.mode is a comma separated list of steps, each run on every device in turn */
    char *devv[32];
    int ndev = 0;
    for (char *name = strtok(devs, ","); name && ndev < 32; name = strtok(NULL, ","))
        devv[ndev++] = name;
    char *save = NULL;
    for (char *m = strtok_r(mode, ",", &save); m; m = strtok_r(NULL, ",", &save)) {
        for (int i = 0; i < ndev; i++) {
            const char *name = devv[i];
            if (!strcmp(m, "read"))
                do_read(name);
            else if (!strcmp(m, "write"))
                do_write(name, chunk, stripe);
            else if (!strcmp(m, "fs"))
                do_fs(name, type);
            else if (!strcmp(m, "fsro"))
                do_fsro(name, type);
            else if (!strcmp(m, "mountfail"))
                do_mountfail(name, type);
            else if (!strcmp(m, "list")) {
                char path[64];
                struct stat st;
                snprintf(path, sizeof path, "/dev/%s", name);
                printf("NODE %s %s\n", name, stat(path, &st) == 0 ? "present" : "missing");
            }
        }
    }
    printf(failures ? "t_raid: %d check(s) failed\n" : "t_raid: ok\n", failures);
    return failures != 0;
}
