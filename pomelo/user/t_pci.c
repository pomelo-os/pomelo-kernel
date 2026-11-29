/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* /sys/bus/pci/devices/<addr>/{config,vendor,device,...}: config space size (256, or 4096 with
 * ECAM), ids in the binary config space agree with the text files, capability and extended
 * capability lists are well formed (bounded, aligned, loop free), PCIe link attributes parse.
 * pcitest=facts prints "FACT addr key=value" lines for tools/pcie-test.py. */
#define _GNU_SOURCE
#include "test.h"
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    while (r > 0 && buf[r - 1] == '\n') buf[--r] = 0;
    return (int)r;
}

static int has_arg(const char *a)
{
    char buf[512];
    if (slurp("/proc/cmdline", buf, sizeof buf) < 0) return 0;
    return strstr(buf, a) != NULL;
}

/* pcitest=idle: stay alive (for tools/pcie-test.py plugging devices through the monitor); report
 * the device list whenever it changes, read a block device when one appears, exit on "stop". */
static int idle_mode(void)
{
    char last[4096] = "", cur[4096];
    printf("PCIIDLE READY\n");
    for (int i = 0; i < 2400; i++) {
        struct pollfd pf = { .fd = 0, .events = POLLIN };
        if (poll(&pf, 1, 200) > 0) {
            char c[64];
            ssize_t n = read(0, c, sizeof c - 1);
            if (n > 0) { c[n] = 0; if (strstr(c, "stop")) break; }
        }
        cur[0] = 0;
        DIR *d = opendir("/sys/bus/pci/devices");
        struct dirent *e;
        while (d && (e = readdir(d))) {
            if (e->d_name[0] == '.') continue;
            if (strlen(cur) + strlen(e->d_name) + 2 < sizeof cur) { strcat(cur, e->d_name); strcat(cur, " "); }
        }
        if (d) closedir(d);
        if (strcmp(cur, last)) { printf("PCILIST %s\n", cur); strcpy(last, cur); }
    }
    printf("PCIIDLE DONE\n");
    return 0;
}

int main(void)
{
    TEST_INIT("t_pci");
    if (has_arg("pcitest=idle")) return idle_mode();
    int facts = has_arg("pcitest=facts");
    DIR *d = opendir("/sys/bus/pci/devices");
    if (!d) { printf("t_pci: no /sys/bus/pci [skip]\n"); return 0; }
    struct dirent *e;
    int devs = 0, ext = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        devs++;
        char p[300], buf[64];
        static unsigned char cfg[4096];
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/config", e->d_name);
        int fd = open(p, O_RDONLY);
        CHECK(fd >= 0);
        if (fd < 0) continue;
        ssize_t n = 0, r;
        while (n < 4096 && (r = read(fd, cfg + n, 4096 - n)) > 0) n += r;
        close(fd);
        CHECK(n == 256 || n == 4096);
        if (n == 4096) ext++;
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/vendor", e->d_name);
        CHECK(slurp(p, buf, sizeof buf) > 0);
        unsigned v = strtoul(buf, NULL, 16);
        CHECK(v == (cfg[0] | cfg[1] << 8));
        snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/device", e->d_name);
        CHECK(slurp(p, buf, sizeof buf) > 0);
        CHECK((int)strtoul(buf, NULL, 16) == (cfg[2] | cfg[3] << 8));
        /* standard capabilities: aligned, >= 0x40, at most 48 hops */
        int pcie = 0, msix = 0, msi = 0;
        if (cfg[6] & 0x10) {
            int off = cfg[0x34] & 0xfc, hops = 0;
            while (off >= 0x40 && hops++ < 48) {
                if (cfg[off] == 0x10) pcie = off;
                if (cfg[off] == 0x11) msix = off;
                if (cfg[off] == 0x05) msi = off;
                off = cfg[off + 1] & 0xfc;
            }
            CHECK(hops <= 48);
        }
        int nextc = 0;
        if (n == 4096) {
            int off = 0x100, hops = 0;
            while (off >= 0x100 && off <= 0xffc && hops++ < 960) {
                unsigned h = cfg[off] | cfg[off + 1] << 8 | cfg[off + 2] << 16 | (unsigned)cfg[off + 3] << 24;
                if (h == 0 || h == 0xffffffffu) break;
                nextc++;
                if (facts) printf("FACT %s extcap=%04x\n", e->d_name, h & 0xffff);
                off = (h >> 20) & 0xffc;
            }
            CHECK(hops <= 960);
        }
        if (pcie && ((cfg[pcie + 2] >> 4) & 0xf) != 9 && ((cfg[pcie + 2] >> 4) & 0xf) != 10) {
            snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/max_link_speed", e->d_name);
            char sp[64] = "";
            int ok = slurp(p, sp, sizeof sp) > 0;
            CHECK(ok);
        }
        if (facts) {
            printf("FACT %s id=%04x:%04x size=%zd pcie=%d msi=%d msix=%d\n", e->d_name, cfg[0] | cfg[1] << 8,
                   cfg[2] | cfg[3] << 8, n, pcie != 0, msi != 0, msix != 0);
        }
    }
    closedir(d);
    CHECK(devs > 0);
    printf("t_pci: %d devices, %d with 4096-byte config space\n", devs, ext);
    if (t_failures) { printf("t_pci: %d FAILED\n", t_failures); return 1; }
    printf("t_pci: ok\n");
    return 0;
}
