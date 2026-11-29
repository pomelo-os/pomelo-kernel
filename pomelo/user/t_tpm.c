/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/*
 * t_tpm: /dev/tpm0 (raw command device), /dev/tpmrm0 (stub) and /sys/class/tpm/tpm0, against swtpm
 * behind QEMU's tpm-tis or tpm-crb (see tools/tpm2-test.py).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test.h"

static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

/* Header-only command skeleton: tag 0x8001, size, command code. */
static size_t cmd_start(uint8_t *c, uint32_t cc)
{
    c[0] = 0x80; c[1] = 0x01;
    put32(c + 2, 10);
    put32(c + 6, cc);
    return 10;
}

static void cmd_finish(uint8_t *c, size_t n) { put32(c + 2, (uint32_t)n); }

/* Write one command and read the whole response; returns its length or -errno. */
static ssize_t xfer(int fd, const uint8_t *c, size_t n, uint8_t *resp, size_t max)
{
    if (write(fd, c, n) != (ssize_t)n)
        return -errno;
    return read(fd, resp, max);
}

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0)
        return -1;
    buf[r] = 0;
    return (int)r;
}

/* How many loaded policy sessions does the TPM have? */
static int sessions_in(int fd, uint32_t prop)
{
    uint8_t c[64], r[512];
    size_t n = cmd_start(c, 0x17a);
    put32(c + n, 1); n += 4;                /* TPM_CAP_HANDLES */
    put32(c + n, prop); n += 4;
    put32(c + n, 16); n += 4;
    cmd_finish(c, n);
    ssize_t k = xfer(fd, c, n, r, sizeof r);
    if (k < 19 || get32(r + 6) != 0)
        return -1;
    return (int)get32(r + 15);              /* header, moreData, capability, then the handle count */
}

/* Loaded (0x02...) plus active policy (0x03...) sessions. */
static int loaded_sessions(int fd)
{
    int a = sessions_in(fd, 0x02000000), b = sessions_in(fd, 0x03000000);
    return a < 0 || b < 0 ? -1 : a + b;
}

int main(void)
{
    TEST_INIT("t_tpm");
    struct stat st;
    CHECK(stat("/dev/tpm0", &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 10 && minor(st.st_rdev) == 224 && (st.st_mode & 0777) == 0660);
    CHECK(stat("/dev/tpmrm0", &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 10 && minor(st.st_rdev) == 223);

    char buf[256];
    CHECK(slurp("/sys/class/tpm/tpm0/tpm_version_major", buf, sizeof buf) > 0 && buf[0] == '2');
    CHECK(slurp("/sys/class/tpm/tpm0/device/description", buf, sizeof buf) > 0 && !strncmp(buf, "TPM 2.0", 7));
    CHECK(slurp("/sys/class/tpm/tpm0/dev", buf, sizeof buf) > 0 && !strncmp(buf, "10:224", 6));
    char iface[32] = "";
    CHECK(slurp("/sys/class/tpm/tpm0/device/interface", iface, sizeof iface) > 0);
    iface[strcspn(iface, "\n")] = 0;
    printf("t_tpm: interface %s\n", iface);
    char pcr9[128], pcr0[128];
    CHECK(slurp("/sys/class/tpm/tpm0/pcr-sha256/9", pcr9, sizeof pcr9) == 65);
    CHECK(slurp("/sys/class/tpm/tpm0/pcr-sha256/0", pcr0, sizeof pcr0) == 65);
    CHECK(strspn(pcr9, "0123456789ABCDEF") == 64 && strspn(pcr9, "0") != 64);   /* the command line was measured into 9 */
    CHECK(strcmp(pcr9, pcr0) != 0);

    errno = 0;
    CHECK(open("/dev/tpmrm0", O_RDWR) == -1 && errno == EOPNOTSUPP);

    int fd = open("/dev/tpm0", O_RDWR);
    REQUIRE(fd >= 0);
    errno = 0;
    CHECK(open("/dev/tpm0", O_RDWR) == -1 && errno == EBUSY);   /* one opener at a time */

    uint8_t c[4200], r[4200];
    /* GetRandom(16), response read in two pieces like tpm2-tools' TCTI does */
    size_t n = cmd_start(c, 0x17b);
    c[n++] = 0; c[n++] = 16;
    cmd_finish(c, n);
    CHECK(write(fd, c, n) == (ssize_t)n);
    CHECK(read(fd, r, 10) == 10 && r[0] == 0x80 && r[1] == 0x01 && get32(r + 2) == 28 && get32(r + 6) == 0);
    CHECK(read(fd, r + 10, 100) == 18);
    CHECK(read(fd, r, 100) == 0);                               /* nothing left */

    /* a second command before the response was read: EBUSY */
    CHECK(write(fd, c, n) == (ssize_t)n);
    errno = 0;
    CHECK(write(fd, c, n) == -1 && errno == EBUSY);
    CHECK(read(fd, r, sizeof r) == 28);
    CHECK(write(fd, c, n) == (ssize_t)n && read(fd, r, sizeof r) == 28);

    /* malformed commands never reach the TPM */
    errno = 0; CHECK(write(fd, c, 5) == -1 && errno == EINVAL);
    uint8_t bad[16];
    memcpy(bad, c, n);
    put32(bad + 2, 99);
    errno = 0; CHECK(write(fd, bad, n) == -1 && errno == EINVAL);   /* header size != length */
    memset(c + n, 0, sizeof c - n);
    put32(c + 2, 4100);
    errno = 0; CHECK(write(fd, c, 4100) == -1 && errno == E2BIG);
    put32(c + 2, 28);

    /* an unknown command code: the TPM answers TPM_RC_COMMAND_CODE (0x143), the device carries on */
    n = cmd_start(c, 0xdeadbeef);
    CHECK(xfer(fd, c, n, r, sizeof r) == 10 && get32(r + 6) == 0x143);

    /* PCR_Read(sha256, PCR 9) agrees with sysfs */
    n = cmd_start(c, 0x17e);
    put32(c + n, 1); n += 4;
    c[n++] = 0; c[n++] = 0x0b; c[n++] = 3; c[n++] = 0; c[n++] = 0x02; c[n++] = 0;
    cmd_finish(c, n);
    ssize_t k = xfer(fd, c, n, r, sizeof r);
    CHECK(k == 62 && get32(r + 6) == 0);
    if (k > 0) {
        char hex[70] = "";
        for (int i = 0; i < 32 && k >= 32; i++)
            sprintf(hex + 2 * i, "%02X", r[k - 32 + i]);
        CHECK(!strncmp(hex, pcr9, 64));
    }

    /* a session the program leaves behind is flushed when the descriptor closes */
    CHECK(loaded_sessions(fd) == 0);
    n = cmd_start(c, 0x176);                /* StartAuthSession */
    put32(c + n, 0x40000007); n += 4;       /* tpmKey = RH_NULL */
    put32(c + n, 0x40000007); n += 4;       /* bind = RH_NULL */
    c[n++] = 0; c[n++] = 16; memset(c + n, 0x5a, 16); n += 16;   /* nonceCaller */
    c[n++] = 0; c[n++] = 0;                 /* encryptedSalt */
    c[n++] = 1;                             /* policy session */
    c[n++] = 0; c[n++] = 0x10;              /* symmetric = NULL */
    c[n++] = 0; c[n++] = 0x0b;              /* SHA-256 */
    cmd_finish(c, n);
    k = xfer(fd, c, n, r, sizeof r);
    CHECK(k >= 14 && get32(r + 6) == 0 && get32(r + 10) >> 24 == 3);
    { int ls = loaded_sessions(fd); printf("t_tpm: loaded policy sessions after StartAuthSession: %d (handle %08x)\n", ls, k >= 14 ? get32(r + 10) : 0); CHECK(ls == 1); }
    close(fd);
    fd = open("/dev/tpm0", O_RDWR);
    REQUIRE(fd >= 0);
    CHECK(loaded_sessions(fd) == 0);
    close(fd);

    /* only root */
    pid_t pid = fork();
    if (pid == 0) {
        if (setuid(1000) != 0)
            _exit(2);
        errno = 0;
        int f = open("/dev/tpm0", O_RDWR);
        _exit(f == -1 && errno == EACCES ? 0 : 3);
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);

    if (t_failures) {
        printf("t_tpm: %d check(s) failed\n", t_failures);
        return 1;
    }
    printf("t_tpm: ok\n");
    return 0;
}
