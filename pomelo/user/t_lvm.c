/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* LVM test.  Reads logical volumes (their hashes are compared by tools/lvm-test.py
 * against what the host computed from the physical volumes with its own mapping),
 * then writes a pattern across segment/stripe boundaries and reads it back. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;
#define CHECK(c) do { if (!(c)) { printf("t_lvm: FAILED %s (line %d, errno %d %s)\n", #c, __LINE__, errno, strerror(errno)); failures++; } } while (0)

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *spec = strstr(cmdline, "lvs=");
    if (!spec) {
        printf("t_lvm: no lvs= on the command line\n");
        return 1;
    }
    char names[256];
    sscanf(spec + 4, "%255[^ \n]", names);
    int write_test = strstr(cmdline, "lvwrite") != NULL;
    for (char *name = strtok(names, ","); name; name = strtok(NULL, ",")) {
        char path[128];
        snprintf(path, sizeof path, "/dev/mapper/vgtest-%s", name);
        int d = open(path, write_test ? O_RDWR : O_RDONLY);
        CHECK(d >= 0);
        if (d < 0)
            continue;
        off_t size = lseek(d, 0, SEEK_END);
        lseek(d, 0, SEEK_SET);
        static unsigned char buf[1 << 16];
        uint64_t h = 0xcbf29ce484222325ULL;
        off_t at = 0;
        ssize_t n;
        while (at < size && (n = read(d, buf, sizeof buf)) > 0) {
            h = fnv(h, buf, (size_t)n);
            at += n;
        }
        CHECK(at == size);
        printf("LV %s %lld %016llx\n", name, (long long)size, (unsigned long long)h);
        if (write_test) {
            /* unaligned region that crosses segment and stripe boundaries */
            off_t off = 12345, len = 150001;
            if (off + len > size)
                len = size - off;
            static unsigned char pat[200000], back[200000];
            for (off_t i = 0; i < len; i++)
                pat[i] = (unsigned char)((i * 7 + name[0]) & 0xff);
            off_t done = 0;
            while (done < len) {
                ssize_t w = pwrite(d, pat + done, (size_t)(len - done), off + done);
                if (w <= 0)
                    break;
                done += w;
            }
            CHECK(done == len);
            CHECK(fsync(d) == 0);
            off_t got = 0;
            while (got < len) {
                ssize_t r = pread(d, back + got, (size_t)(len - got), off + got);
                if (r <= 0)
                    break;
                got += r;
            }
            CHECK(got == len && memcmp(pat, back, (size_t)len) == 0);
            printf("WROTE %s %lld %lld %d\n", name, (long long)off, (long long)len, name[0]);
        }
        /* the other names refer to the same device */
        char alt[128];
        snprintf(alt, sizeof alt, "/dev/vgtest/%s", name);
        int a = open(alt, O_RDONLY);
        CHECK(a >= 0 && lseek(a, 0, SEEK_END) == size);
        if (a >= 0)
            close(a);
        close(d);
    }
    printf(failures ? "t_lvm: %d check(s) failed\n" : "t_lvm: ok\n", failures);
    return failures != 0;
}
