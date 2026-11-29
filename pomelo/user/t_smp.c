/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* SMP phase A: every processor the firmware lists is online, visible through the standard interfaces
 * (/sys/devices/system/cpu/online, /proc/cpuinfo, sysconf), and the application processors are alive:
 * their local APIC timers tick and they have answered the boot-time IPI (Pomelo's /proc/smp). */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>

static ssize_t slurp(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n >= 0)
        buf[n] = 0;
    return n;
}

struct cpu_stat { unsigned long ticks, ipis, switches; };
static unsigned long max_apic_id;

/* Parse /proc/smp: "present P", "online O", "cpu I apic A ticks T ipis N". */
static int read_smp(struct cpu_stat *st, int max, int *present)
{
    static char buf[65536];
    if (slurp("/proc/smp", buf, sizeof buf) < 0)
        return -1;
    int online = -1, cpus = 0;
    char *save, *line = strtok_r(buf, "\n", &save);
    for (; line; line = strtok_r(NULL, "\n", &save)) {
        unsigned long idx, apic, ticks, ipis, sw = 0;
        int v;
        if (sscanf(line, "present %d", &v) == 1)
            *present = v;
        else if (sscanf(line, "online %d", &v) == 1)
            online = v;
        else if (sscanf(line, "cpu %lu apic %lu ticks %lu ipis %lu switches %lu", &idx, &apic, &ticks, &ipis, &sw) >= 4 && idx < (unsigned long)max) {
            st[idx].switches = sw;
            if (apic > max_apic_id)
                max_apic_id = apic;
            st[idx].ticks = ticks;
            st[idx].ipis = ipis;
            cpus++;
        }
    }
    CHECK(cpus == online);
    return online;
}

int main(void)
{
    TEST_INIT("t_smp");
    static char buf[65536];

    REQUIRE(slurp("/sys/devices/system/cpu/online", buf, sizeof buf) > 0);
    int lo = 0, hi = 0;
    int got = sscanf(buf, "%d-%d", &lo, &hi);
    int n = got == 2 ? hi + 1 : 1;
    CHECK(lo == 0 && n >= 1);
    CHECK(sysconf(_SC_NPROCESSORS_ONLN) == n);

    REQUIRE(slurp("/proc/cpuinfo", buf, sizeof buf) > 0);
    int procs = 0;
    for (char *p = buf; (p = strstr(p, "processor\t:")); p++)
        procs++;
    CHECK(procs == n);
    printf("t_smp: %d cpu(s) online\n", n);

    struct cpu_stat before[256] = {{0}}, after[256] = {{0}};
    int present = 0;
    int online = read_smp(before, 256, &present);
    if (online < 0) {
        printf("t_smp: no /proc/smp (not Pomelo): skipping the per-CPU liveness checks\n");
        TEST_DONE();
    }
    CHECK(online == n);
    CHECK(present == online); /* every processor the firmware lists came up */
    struct timespec ts = { 0, 200 * 1000 * 1000 };
    nanosleep(&ts, NULL);
    read_smp(after, 256, &present);
    CHECK(after[0].switches > 0); /* the boot CPU has switched between threads (phase B: per-CPU counters) */
    for (int i = 1; i < n && i < 256; i++) {
        CHECK(after[i].ticks > before[i].ticks); /* its local APIC timer keeps firing */
        CHECK(after[i].ipis >= 1);               /* it took the boot-time ping IPI */
    }
    printf("t_smp: highest APIC id %lu\n", max_apic_id);
    TEST_DONE();
}
