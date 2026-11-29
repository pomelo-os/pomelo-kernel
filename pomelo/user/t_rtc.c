/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/*
 * t_rtc: the CMOS clock as /dev/rtc0 (ioctls, alarm and update events, sysfs, hwclock).
 * QEMU is started with -rtc base=2031-07-08T09:10:11 (see tools/misc-test.py), so the guest
 * can tell the RTC from the kernel's own boot time.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/rtc.h>
#include "test.h"

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static time_t tm_epoch(const struct rtc_time *t)
{
    struct tm tm = {.tm_sec = t->tm_sec, .tm_min = t->tm_min, .tm_hour = t->tm_hour, .tm_mday = t->tm_mday, .tm_mon = t->tm_mon, .tm_year = t->tm_year};
    return timegm(&tm);
}

static int run(const char *const argv[])
{
    pid_t pid = fork();
    if (pid == 0) {
        execv("/bin/busybox", (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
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

int main(void)
{
    TEST_INIT("t_rtc");
    int fd = open("/dev/rtc0", O_RDWR);
    REQUIRE(fd >= 0);
    struct rtc_time t;
    CHECK(ioctl(fd, RTC_RD_TIME, &t) == 0);
    printf("t_rtc: RTC reads %04d-%02d-%02d %02d:%02d:%02d wday %d yday %d\n", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, t.tm_wday, t.tm_yday);
    /* started with -rtc base=2031-07-08T09:10:11 (a Tuesday, day 188) */
    CHECK(t.tm_year == 131 && t.tm_mon == 6 && t.tm_mday == 8 && t.tm_hour == 9 && t.tm_min >= 10 && t.tm_min <= 12);
    CHECK(t.tm_wday == 2 && t.tm_yday == 188);
    CHECK(access("/dev/rtc", F_OK) == 0);

    /* sysfs */
    char buf[256];
    CHECK(slurp("/sys/class/rtc/rtc0/name", buf, sizeof buf) > 0 && !strncmp(buf, "rtc_cmos", 8));
    CHECK(slurp("/sys/class/rtc/rtc0/date", buf, sizeof buf) > 0 && !strncmp(buf, "2031-07-08", 10));
    CHECK(slurp("/sys/class/rtc/rtc0/time", buf, sizeof buf) > 0 && !strncmp(buf, "09:", 3));
    CHECK(slurp("/sys/class/rtc/rtc0/since_epoch", buf, sizeof buf) > 0 && labs(atol(buf) - (long)tm_epoch(&t)) <= 3);
    CHECK(slurp("/sys/class/rtc/rtc0/hctosys", buf, sizeof buf) > 0 && buf[0] == '1');
    CHECK(slurp("/sys/class/rtc/rtc0/dev", buf, sizeof buf) > 0 && !strncmp(buf, "252:0", 5));
    CHECK(slurp("/sys/class/rtc/rtc0/wakealarm", buf, sizeof buf) == 1);   /* just the newline: disarmed */

    /* battery flag */
    int vl = -1;
    CHECK(ioctl(fd, RTC_VL_READ, &vl) == 0 && vl == 0);

    /* argument validation */
    struct rtc_time bad = t;
    bad.tm_mday = 31; bad.tm_mon = 3;   /* April 31 */
    errno = 0; CHECK(ioctl(fd, RTC_SET_TIME, &bad) == -1 && errno == EINVAL);
    bad = t; bad.tm_hour = 24;
    errno = 0; CHECK(ioctl(fd, RTC_SET_TIME, &bad) == -1 && errno == EINVAL);
    bad = t; bad.tm_year = 69;
    errno = 0; CHECK(ioctl(fd, RTC_SET_TIME, &bad) == -1 && errno == EINVAL);
    bad = t; bad.tm_year = 200;
    errno = 0; CHECK(ioctl(fd, RTC_SET_TIME, &bad) == -1 && errno == EINVAL);
    errno = 0; CHECK(ioctl(fd, RTC_RD_TIME, (void *)1) == -1 && errno == EFAULT);
    errno = 0; CHECK(ioctl(fd, RTC_SET_TIME, NULL) == -1 && errno == EFAULT);
    errno = 0; CHECK(ioctl(fd, RTC_PIE_ON, 0) == -1 && errno == EINVAL);
    errno = 0; CHECK(ioctl(fd, _IO('p', 0x7f), 0) == -1 && errno == ENOTTY);
    struct rtc_time al = {.tm_sec = 60, .tm_min = 0, .tm_hour = 0};
    errno = 0; CHECK(ioctl(fd, RTC_ALM_SET, &al) == -1 && errno == EINVAL);
    errno = 0; CHECK(read(fd, buf, 3) == -1 && errno == EINVAL);

    /* an unprivileged user may not open the device (0660 root) */
    pid_t pid = fork();
    if (pid == 0) {
        setuid(1000);
        int f = open("/dev/rtc0", O_RDONLY);
        _exit(f < 0 && errno == EACCES ? 0 : 1);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* set the clock across a day, month and year boundary and a leap day, read it back */
    static const struct { int y, mo, d, h, mi, s; time_t epoch; } sets[] = {
        {2031, 12, 31, 23, 59, 58, 0}, {2032, 2, 29, 12, 0, 0, 0}, {2000, 1, 1, 0, 0, 0, 0}, {2099, 12, 31, 23, 59, 50, 0}, {2038, 1, 19, 3, 14, 7, 0}, {1999, 12, 31, 23, 59, 55, 0},
    };
    for (unsigned i = 0; i < sizeof sets / sizeof *sets; i++) {
        struct rtc_time w = {.tm_sec = sets[i].s, .tm_min = sets[i].mi, .tm_hour = sets[i].h, .tm_mday = sets[i].d, .tm_mon = sets[i].mo - 1, .tm_year = sets[i].y - 1900};
        int r = ioctl(fd, RTC_SET_TIME, &w);
        if (sets[i].y < 1970) { /* before the epoch of the RTC: refused? 1999 is fine */ }
        CHECK(r == 0);
        struct rtc_time g;
        CHECK(ioctl(fd, RTC_RD_TIME, &g) == 0);
        long diff = (long)(tm_epoch(&g) - tm_epoch(&w));
        printf("t_rtc: set %04d-%02d-%02d %02d:%02d:%02d, read %04d-%02d-%02d %02d:%02d:%02d wday %d (diff %ld s)\n", sets[i].y, sets[i].mo, sets[i].d, sets[i].h, sets[i].mi, sets[i].s,
               g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec, g.tm_wday, diff);
        CHECK(diff >= 0 && diff <= 2);
        struct tm chk = {.tm_year = g.tm_year, .tm_mon = g.tm_mon, .tm_mday = g.tm_mday};
        time_t tt = timegm(&chk);
        struct tm back;
        gmtime_r(&tt, &back);
        CHECK(back.tm_wday == g.tm_wday && back.tm_yday == g.tm_yday);
    }

    /* start from a known time for the alarms: 2031-07-08 23:59:58 (alarm across midnight) */
    struct rtc_time w = {.tm_sec = 58, .tm_min = 59, .tm_hour = 23, .tm_mday = 8, .tm_mon = 6, .tm_year = 131};
    CHECK(ioctl(fd, RTC_SET_TIME, &w) == 0);

    /* time-of-day alarm 3 s ahead, AIE, blocking read */
    CHECK(ioctl(fd, RTC_RD_TIME, &t) == 0);
    time_t base = tm_epoch(&t);
    struct rtc_time a = {0};
    time_t at = base + 3;
    struct tm *at_tm = gmtime(&at);
    a.tm_sec = at_tm->tm_sec; a.tm_min = at_tm->tm_min; a.tm_hour = at_tm->tm_hour;
    a.tm_mday = a.tm_mon = a.tm_year = -1;
    CHECK(ioctl(fd, RTC_ALM_SET, &a) == 0);
    struct rtc_time ar;
    CHECK(ioctl(fd, RTC_ALM_READ, &ar) == 0 && ar.tm_sec == a.tm_sec && ar.tm_min == a.tm_min && ar.tm_hour == a.tm_hour);
    CHECK(ioctl(fd, RTC_AIE_ON, 0) == 0);
    double t0 = now();
    unsigned long data = 0;
    ssize_t n = read(fd, &data, sizeof data);
    double dt = now() - t0;
    printf("t_rtc: alarm: read returned %zd, data %#lx after %.2f s\n", n, data, dt);
    CHECK(n == 8 && (data & 0xff) == (RTC_IRQF | RTC_AF) && (data >> 8) >= 1);
    CHECK(dt > 1.5 && dt < 4.5);
    CHECK(ioctl(fd, RTC_RD_TIME, &t) == 0 && t.tm_mday == 9 && t.tm_hour == 0);   /* it crossed midnight */
    CHECK(ioctl(fd, RTC_AIE_OFF, 0) == 0);
    /* nothing pending now */
    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    errno = 0; CHECK(read(fd, &data, sizeof data) == -1 && errno == EAGAIN);
    struct pollfd pf = {fd, POLLIN, 0};
    CHECK(poll(&pf, 1, 0) == 0);
    fcntl(fd, F_SETFL, fl);

    /* 32-bit sized read */
    CHECK(ioctl(fd, RTC_ALM_SET, &(struct rtc_time){.tm_sec = -1, .tm_min = -1, .tm_hour = -1}) == 0);   /* every second */
    CHECK(ioctl(fd, RTC_AIE_ON, 0) == 0);
    uint32_t d32 = 0;
    CHECK(read(fd, &d32, 4) == 4 && (d32 & RTC_AF));
    CHECK(ioctl(fd, RTC_AIE_OFF, 0) == 0);

    /* update interrupts: one per second */
    CHECK(ioctl(fd, RTC_UIE_ON, 0) == 0);
    CHECK(read(fd, &data, sizeof data) == 8 && (data & RTC_UF));
    t0 = now();
    for (int i = 0; i < 3; i++) {
        CHECK(read(fd, &data, sizeof data) == 8 && (data & 0xff) == (RTC_IRQF | RTC_UF));
    }
    dt = now() - t0;
    printf("t_rtc: three update interrupts in %.2f s\n", dt);
    CHECK(dt > 1.7 && dt < 3.6);
    CHECK(ioctl(fd, RTC_UIE_OFF, 0) == 0);

    /* WKALM_SET / WKALM_RD with poll() */
    CHECK(ioctl(fd, RTC_RD_TIME, &t) == 0);
    struct rtc_wkalrm wk;
    memset(&wk, 0, sizeof wk);
    at = tm_epoch(&t) + 2;
    at_tm = gmtime(&at);
    wk.enabled = 1;
    wk.time.tm_sec = at_tm->tm_sec; wk.time.tm_min = at_tm->tm_min; wk.time.tm_hour = at_tm->tm_hour;
    wk.time.tm_mday = at_tm->tm_mday; wk.time.tm_mon = at_tm->tm_mon; wk.time.tm_year = at_tm->tm_year;
    CHECK(ioctl(fd, RTC_WKALM_SET, &wk) == 0);
    struct rtc_wkalrm rd;
    memset(&rd, 0, sizeof rd);
    CHECK(ioctl(fd, RTC_WKALM_RD, &rd) == 0 && rd.enabled == 1 && rd.time.tm_sec == wk.time.tm_sec);
    pf.revents = 0;
    t0 = now();
    CHECK(poll(&pf, 1, 5000) == 1 && (pf.revents & POLLIN));
    dt = now() - t0;
    printf("t_rtc: wake alarm poll returned after %.2f s\n", dt);
    CHECK(dt > 0.8 && dt < 3.5);
    CHECK(read(fd, &data, sizeof data) == 8 && (data & RTC_AF));
    /* more than 24 h ahead cannot be armed (time-of-day alarm only) */
    wk.time.tm_mday += 2;
    errno = 0; CHECK(ioctl(fd, RTC_WKALM_SET, &wk) == -1 && errno == EINVAL);
    /* the alarm in the past is refused too */
    wk.time = t; wk.time.tm_sec = (t.tm_sec + 58) % 60; wk.time.tm_year -= 1;
    errno = 0; CHECK(ioctl(fd, RTC_WKALM_SET, &wk) == -1 && errno == EINVAL);

    /* sysfs wakealarm: relative and absolute, disarm */
    int wfd = open("/sys/class/rtc/rtc0/wakealarm", O_WRONLY | O_TRUNC);
    REQUIRE(wfd >= 0);
    CHECK(write(wfd, "+30\n", 4) == 4);
    close(wfd);
    CHECK(slurp("/sys/class/rtc/rtc0/wakealarm", buf, sizeof buf) > 2 && labs(atol(buf) - (long)(tm_epoch(&t) + 30)) < 6);
    printf("t_rtc: wakealarm after +30: %s", buf);
    wfd = open("/sys/class/rtc/rtc0/wakealarm", O_WRONLY | O_TRUNC);
    errno = 0; CHECK(write(wfd, "junk", 4) == -1 && errno == EINVAL);
    errno = 0; CHECK(write(wfd, "+200000", 7) == -1 && errno == EINVAL);   /* beyond 24 h */
    CHECK(write(wfd, "0\n", 2) == 2);
    close(wfd);
    CHECK(slurp("/sys/class/rtc/rtc0/wakealarm", buf, sizeof buf) == 1);
    close(fd);

    /* hwclock (busybox): -w writes the system time to the RTC, -r reads it.  (The kernel has no
       settimeofday, so `hwclock -s` cannot work: it must fail cleanly.) */
    fd = open("/dev/rtc0", O_RDWR);
    struct rtc_time far = {.tm_sec = 0, .tm_min = 0, .tm_hour = 0, .tm_mday = 1, .tm_mon = 0, .tm_year = 140};   /* 2040-01-01 */
    CHECK(ioctl(fd, RTC_SET_TIME, &far) == 0);
    struct timeval tv;
    gettimeofday(&tv, NULL);
    const char *const w_args[] = {"busybox", "hwclock", "-w", "-u", NULL};
    CHECK(run(w_args) == 0);
    CHECK(ioctl(fd, RTC_RD_TIME, &t) == 0 && labs((long)tm_epoch(&t) - (long)tv.tv_sec) <= 4);
    printf("t_rtc: hwclock -w wrote %04d-%02d-%02d %02d:%02d:%02d (system time %ld)\n", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, (long)tv.tv_sec);
    const char *const r_args[] = {"busybox", "hwclock", "-r", "-u", NULL};
    CHECK(run(r_args) == 0);
    const char *const s_args[] = {"busybox", "hwclock", "-s", "-u", NULL};
    CHECK(run(s_args) != 0);
    close(fd);

    if (t_failures) {
        printf("t_rtc: %d check(s) failed\n", t_failures);
        return 1;
    }
    printf("t_rtc: ok\n");
    return 0;
}
