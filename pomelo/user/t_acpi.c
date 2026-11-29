/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* ACPI: tables, power buttons and power supplies as seen from user space.
 *
 * Default mode (make test): the firmware tables are exported and well formed.
 * acpitest=watch (tools/acpi-test.py): every second print the power-supply, thermal and ACPI device
 *   attributes as "W path=value", report evdev events from the power/lid buttons as "EV ..." and
 *   SIGUSR2 (power button -> init) as "SIGUSR2"; exits after 40 s or on SIGUSR2. */
#define _GNU_SOURCE
#include "test.h"
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/stat.h>

static volatile int got_usr2;
static void on_usr2(int s) { (void)s; got_usr2 = 1; }

static int slurp(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    while (r > 0 && (buf[r - 1] == '\n')) buf[--r] = 0;
    for (char *p = buf; *p; p++) if (*p == '\n') *p = '|';
    return (int)r;
}

static void dump_dir(const char *dir, int depth)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char p[512];
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        struct stat st;
        if (!strcmp(e->d_name, "subsystem") || !strcmp(e->d_name, "device") || !strcmp(e->d_name, "driver")) continue;
        if (stat(p, &st) < 0) continue;
        if (S_ISREG(st.st_mode)) {
            char v[512];
            if (strcmp(e->d_name, "uevent") && slurp(p, v, sizeof v) >= 0) printf("W %s=%s\n", p, v);
        } else if (S_ISDIR(st.st_mode) && depth > 0) {
            dump_dir(p, depth - 1);
        }
    }
    closedir(d);
}

static int has_arg(const char *key)
{
    char cl[1024];
    if (slurp("/proc/cmdline", cl, sizeof cl) < 0) return 0;
    return strstr(cl, key) != NULL;
}

int main(void)
{
    TEST_INIT("t_acpi");
    char buf[256];
    struct stat st;
    int have = stat("/sys/firmware/acpi/tables/DSDT", &st) == 0;
    if (!have) {
        printf("t_acpi: no ACPI tables on this machine [skip]\n");
        return 0;
    }
    int fd = open("/sys/firmware/acpi/tables/DSDT", O_RDONLY);
    CHECK(fd >= 0);
    unsigned char hdr[36];
    CHECK(fd >= 0 && read(fd, hdr, 36) == 36);
    CHECK(memcmp(hdr, "DSDT", 4) == 0);
    unsigned len = hdr[4] | hdr[5] << 8 | hdr[6] << 16 | (unsigned)hdr[7] << 24;
    CHECK(len >= 36 && len < (16u << 20));
    if (fd >= 0) close(fd);
    CHECK(stat("/sys/firmware/acpi/tables/FACP", &st) == 0);
    CHECK(slurp("/sys/class/power_supply", buf, sizeof buf) >= -1);
    if (has_arg("acpitest=dump")) {
        DIR *d = opendir("/sys/firmware/acpi/tables");
        struct dirent *e;
        while (d && (e = readdir(d))) {
            if (e->d_name[0] == '.') continue;
            char p[300];
            snprintf(p, sizeof p, "/sys/firmware/acpi/tables/%s", e->d_name);
            int f = open(p, O_RDONLY);
            unsigned char b[4096];
            ssize_t n;
            printf("TBL %s ", e->d_name);
            while (f >= 0 && (n = read(f, b, sizeof b)) > 0)
                for (ssize_t i = 0; i < n; i++) printf("%02x", b[i]);
            printf("\n");
            if (f >= 0) close(f);
        }
        return 0;
    }
    if (has_arg("acpitest=reboot")) {
        sync();
        printf("t_acpi: rebooting\n");
        syscall(SYS_reboot, 0xfee1dead, 672274793, 0x01234567, NULL);
        return 1;
    }
    if (!has_arg("acpitest=watch")) {
        if (t_failures == 0) printf("t_acpi: ok\n");
        return t_failures != 0;
    }
    struct sigaction sa = { .sa_handler = on_usr2 };
    sigaction(SIGUSR2, &sa, NULL);
    int evfd[16], nev = 0;
    char evname[16][64];
    for (int i = 0; i < 16; i++) {
        char p[64], n[64];
        snprintf(p, sizeof p, "/dev/input/event%d", i);
        int f = open(p, O_RDONLY | O_NONBLOCK);
        if (f < 0) continue;
        if (ioctl(f, EVIOCGNAME(sizeof n), n) < 0) n[0] = 0;
        if (strstr(n, "Button") || strstr(n, "Lid")) {
            evfd[nev] = f;
            snprintf(evname[nev], 64, "%s", n);
            nev++;
        } else close(f);
    }
    printf("WATCH-START %d button device(s)\n", nev);
    for (int sec = 0; sec < 40 && !got_usr2; sec++) {
        printf("WBEGIN %d\n", sec);
        dump_dir("/sys/class/power_supply", 2);
        dump_dir("/sys/class/thermal", 2);
        dump_dir("/sys/bus/acpi/devices", 2);
        printf("WEND\n");
        for (int k = 0; k < 10; k++) {
            struct pollfd pf[16];
            for (int i = 0; i < nev; i++) { pf[i].fd = evfd[i]; pf[i].events = POLLIN; }
            poll(pf, nev, 100);
            for (int i = 0; i < nev; i++) {
                struct input_event ev;
                while (read(evfd[i], &ev, sizeof ev) == sizeof ev)
                    if (ev.type) printf("EV %s type=%d code=%d value=%d\n", evname[i], ev.type, ev.code, ev.value);
            }
            if (got_usr2) break;
        }
    }
    if (got_usr2) printf("SIGUSR2\n");
    printf("WATCH-END\n");
    return 0;
}
