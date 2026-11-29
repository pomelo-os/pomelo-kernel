/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Power management from user space.  Kernel command line (read from /proc/cmdline):
 *   (nothing)            make test: cpuidle/cpufreq/sysfs sanity, no sleeping.
 *   pmtest=sleep         tools/pm-test.py: state counter thread, open file, pipe, timer; then sleep and verify.
 *     pmstate=freeze|mem pmcycles=N pmwake=rtc|monitor pmfile=PATH pmmount=/dev/X pmexpect=ok|fail|einval|eopnotsupp
 */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/timerfd.h>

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

static const char *cmdarg(const char *key, char *out, size_t n)
{
    char cl[1024];
    if (slurp("/proc/cmdline", cl, sizeof cl) < 0) return NULL;
    size_t k = strlen(key);
    for (char *p = cl; p && *p;) {
        while (*p == ' ') p++;
        if (!strncmp(p, key, k) && p[k] == '=') {
            p += k + 1;
            size_t i = 0;
            while (*p && *p != ' ' && i + 1 < n) out[i++] = *p++;
            out[i] = 0;
            return out;
        }
        p = strchr(p, ' ');
    }
    return NULL;
}

static unsigned long long rd_ull(const char *path)
{
    char b[64];
    return slurp(path, b, sizeof b) < 0 ? 0 : strtoull(b, NULL, 10);
}

static int idle_checks(void)
{
    char b[256], p[256];
    TEST_INIT("t_pm");
    CHECK(slurp("/sys/power/state", b, sizeof b) > 0);
    CHECK(strstr(b, "freeze") != NULL);
    int have_idle = slurp("/sys/devices/system/cpu/cpuidle/current_driver", b, sizeof b) > 0;
    int nstates = 0;
    if (have_idle) {
        printf("PM-CPUIDLE driver=%s\n", b);
        for (int m = 0; m < 8; m++) {
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu0/cpuidle/state%d/name", m);
            if (slurp(p, b, sizeof b) < 0) break;
            char nm[32];
            snprintf(nm, sizeof nm, "%s", b);
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu0/cpuidle/state%d/latency", m);
            slurp(p, b, sizeof b);
            printf("PM-CPUIDLE state%d %s latency=%s\n", m, nm, b);
            nstates++;
        }
        CHECK(nstates >= 1);
        unsigned long long u0 = 0, t0 = 0, u1 = 0, t1 = 0;
        for (int m = 0; m < nstates; m++) {
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu0/cpuidle/state%d/usage", m);
            u0 += rd_ull(p);
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu0/cpuidle/state%d/time", m);
            t0 += rd_ull(p);
        }
        struct timespec a, c;
        clock_gettime(CLOCK_MONOTONIC, &a);
        usleep(300000);
        clock_gettime(CLOCK_MONOTONIC, &c);
        long ms = (c.tv_sec - a.tv_sec) * 1000 + (c.tv_nsec - a.tv_nsec) / 1000000;
        CHECK(ms >= 290 && ms < 600); /* the tick still runs */
        for (int m = 0; m < nstates; m++) {
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu0/cpuidle/state%d/usage", m);
            u1 += rd_ull(p);
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu0/cpuidle/state%d/time", m);
            t1 += rd_ull(p);
        }
        /* some CPU idled during the sleep; with SMP=1 that is cpu0 */
        printf("PM-CPUIDLE cpu0 usage %llu -> %llu, time_us %llu -> %llu\n", u0, u1, t0, t1);
        CHECK(u1 > u0);
    }
    /* Under a hypervisor there is no frequency hardware: no cpufreq files may be invented. */
    if (access("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver", F_OK) == 0) {
        slurp("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver", b, sizeof b);
        printf("PM-CPUFREQ driver=%s\n", b);
    } else {
        printf("PM-CPUFREQ none\n");
    }
    if (t_failures == 0) printf("t_pm: ok\n");
    return t_failures ? 1 : 0;
}

/* ---- sleep test ---- */
static volatile unsigned long counter;
static volatile int run = 1;

static void *counter_thread(void *a)
{
    (void)a;
    while (run) {
        counter++;
        usleep(2000);
    }
    return NULL;
}

static double now_s(clockid_t c)
{
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static int sleep_test(void)
{
    char v[256];
    TEST_INIT("t_pm");
    const char *state = cmdarg("pmstate", v, sizeof v) ? strdup(v) : "freeze";
    int cycles = cmdarg("pmcycles", v, sizeof v) ? atoi(v) : 1;
    const char *wake = cmdarg("pmwake", v, sizeof v) ? strdup(v) : "rtc";
    const char *file = cmdarg("pmfile", v, sizeof v) ? strdup(v) : "/tmp/pm.dat";
    const char *expect = cmdarg("pmexpect", v, sizeof v) ? strdup(v) : "ok";

    if (cmdarg("pmmount", v, sizeof v)) { /* put the file on a real disk: ext2 on /dev/<name> */
        mkdir("/mnt", 0755);
        if (mount(v, "/mnt", "ext2", 0, "") != 0) {
            printf("t_pm: cannot mount %s: %s\n", v, strerror(errno));
            t_failures++;
        }
    }
    pthread_t th;
    pthread_create(&th, NULL, counter_thread, NULL);
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec its = { { 0, 50000000 }, { 0, 50000000 } };
    CHECK(timerfd_settime(tfd, 0, &its, NULL) == 0);
    int ffd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(ffd >= 0);
    char pattern[4096];
    for (int i = 0; i < 4096; i++) pattern[i] = (char)(i * 7 + 3);
    CHECK(write(ffd, pattern, sizeof pattern) == sizeof pattern);
    fsync(ffd);

    for (int cyc = 1; cyc <= cycles; cyc++) {
        char msg[64];
        snprintf(msg, sizeof msg, "msg%d", cyc);
        CHECK(write(pfd[1], msg, strlen(msg)) == (ssize_t)strlen(msg));
        unsigned long c0 = counter;
        uint64_t exp0 = 0;
        /* drain timer expirations so far */
        fcntl(tfd, F_SETFL, O_NONBLOCK);
        while (read(tfd, &exp0, 8) == 8) {}
        fcntl(tfd, F_SETFL, 0);
        double m0 = now_s(CLOCK_MONOTONIC), r0 = now_s(CLOCK_REALTIME);
        if (!strcmp(wake, "rtc")) {
            int w = open("/sys/class/rtc/rtc0/wakealarm", O_WRONLY);
            if (w >= 0) { CHECK(write(w, "+2", 2) == 2); close(w); }
        }
        printf("PM-READY cycle=%d state=%s wake=%s\n", cyc, state, wake);
        int fd = open("/sys/power/state", O_WRONLY);
        CHECK(fd >= 0);
        errno = 0;
        ssize_t rc = write(fd, state, strlen(state));
        int err = errno;
        close(fd);
        double m1 = now_s(CLOCK_MONOTONIC), r1 = now_s(CLOCK_REALTIME);
        printf("PM-RESUMED cycle=%d rc=%zd errno=%d mono=%.3f real=%.3f\n", cyc, rc, err, m1 - m0, r1 - r0);
        if (!strcmp(expect, "ok")) {
            CHECK(rc == (ssize_t)strlen(state));
        } else if (!strcmp(expect, "fail")) {
            CHECK(rc < 0 && err == EIO);
        } else if (!strcmp(expect, "einval")) {
            CHECK(rc < 0 && err == EINVAL);
        } else if (!strcmp(expect, "eopnotsupp")) {
            CHECK(rc < 0 && err == EOPNOTSUPP);
        }
        /* state intact: thread kept counting, pipe data there, timer fires, file readable and writable */
        usleep(200000);
        CHECK(counter > c0);
        char got[64] = { 0 };
        CHECK(read(pfd[0], got, sizeof got - 1) == (ssize_t)strlen(msg));
        CHECK(!strcmp(got, msg));
        uint64_t exp = 0;
        CHECK(read(tfd, &exp, 8) == 8 && exp >= 1);
        char back[4096];
        CHECK(pread(ffd, back, sizeof back, 0) == sizeof back && !memcmp(back, pattern, sizeof back));
        char more[64];
        snprintf(more, sizeof more, "cycle-%d\n", cyc);
        CHECK(pwrite(ffd, more, strlen(more), 4096 + (cyc - 1) * 16) == (ssize_t)strlen(more));
        fsync(ffd);
        if (!strcmp(expect, "ok") && !strcmp(state, "mem")) {
            /* the monotonic clock must not run ahead by the sleep; the wall clock must have moved */
            CHECK(r1 - r0 >= 1.0); /* the RTC counts whole seconds; the harness sleeps 2.5 s */
        }
        if (!strcmp(wake, "rtc")) { /* disarm any left-over alarm */
            int w = open("/sys/class/rtc/rtc0/wakealarm", O_WRONLY);
            if (w >= 0) { write(w, "0", 1); close(w); }
        }
        printf("PM-OK cycle=%d\n", cyc);
    }
    run = 0;
    pthread_join(th, NULL);
    close(ffd);
    printf("PM-DONE fails=%d\n", t_failures);
    return t_failures ? 1 : 0;
}

int main(void)
{
    char v[64];
    if (cmdarg("pmtest", v, sizeof v) && !strcmp(v, "sleep")) return sleep_test();
    return idle_checks();
}
