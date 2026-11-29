/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Nice levels and scheduling policies (docs/scheduler.md).
 *
 *  1. setpriority/getpriority/nice semantics: clamping, errors, per-thread nice, PRIO_PGRP / PRIO_USER,
 *     inheritance across fork, clone and execve, permission failures after dropping root.
 *  2. sched_{get,set}scheduler/param/attr, priority ranges, real-time classes refused, getcpu.
 *  3. CPU shares: hog threads pinned to one CPU with different nice values / policies share it in proportion to the
 *     Linux weights (iteration counts, generous bounds), a nice 19 hog costs a nice 0 worker only a few percent, a
 *     sleeper wakes quickly among hogs, no thread starves.
 *  4. /proc: nice and priority in stat, Cpus_allowed of a pinned thread, /proc/PID/task, utime growth.
 *
 * Runs in a few seconds (about 8 s with the CPU-share part), also on a Linux host.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "test.h"

#ifndef SCHED_IDLE
#define SCHED_IDLE 5
#endif
#ifndef SCHED_BATCH
#define SCHED_BATCH 3
#endif

struct sattr { uint32_t size, policy; uint64_t flags; int32_t nice; uint32_t prio; uint64_t rt, dl, per; uint32_t umin, umax; };

static int gettid_(void) { return (int)syscall(SYS_gettid); }
static int getnice(int which, int who) { errno = 0; int r = getpriority(which, who); return r; }
static int sattr_set(int pid, uint32_t policy, int nice, uint64_t flags)
{
    struct sattr a; memset(&a, 0, sizeof a);
    a.size = sizeof a; a.policy = policy; a.nice = nice; a.flags = flags;
    return (int)syscall(SYS_sched_setattr, pid, &a, 0);
}
static int sattr_get(int pid, struct sattr *a)
{
    memset(a, 0, sizeof *a);
    return (int)syscall(SYS_sched_getattr, pid, a, sizeof *a, 0);
}

static double now(void)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* --- 1. setpriority & friends ------------------------------------------------------------------------------- */

static volatile int thr_seen_nice = 99, thr_main_nice_after = 99, thr_inherited = 99;

static void *thr_self_nice(void *arg)
{
    (void)arg;
    thr_inherited = getnice(PRIO_PROCESS, gettid_());      /* inherited from the creator */
    CHECK(setpriority(PRIO_PROCESS, gettid_(), 11) == 0);
    thr_seen_nice = getnice(PRIO_PROCESS, gettid_());
    return NULL;
}

static int report_mode(void)
{
    /* Re-exec'ed child: exit status encodes nice and policy. */
    int n = getnice(PRIO_PROCESS, 0);
    int pol = sched_getscheduler(0) & 7;
    return (n + 20) | (pol == SCHED_BATCH ? 64 : pol == SCHED_IDLE ? 128 : 0);
}

static void test_priority_api(void)
{
    CHECK(getnice(PRIO_PROCESS, 0) == 0);
    CHECK(setpriority(PRIO_PROCESS, 0, 5) == 0);
    CHECK(getnice(PRIO_PROCESS, 0) == 5);
    CHECK(nice(3) == 8);
    CHECK(getnice(PRIO_PROCESS, 0) == 8);
    CHECK(setpriority(PRIO_PROCESS, 0, 100) == 0);        /* clamped */
    CHECK(getnice(PRIO_PROCESS, 0) == 19);
    CHECK(setpriority(PRIO_PROCESS, 0, -100) == 0);       /* root: clamped to -20 */
    CHECK(getnice(PRIO_PROCESS, 0) == -20);
    CHECK(setpriority(PRIO_PROCESS, 0, 0) == 0);
    CHECK(getnice(PRIO_PROCESS, 0) == 0);

    errno = 0; CHECK(setpriority(77, 0, 0) == -1 && errno == EINVAL);
    errno = 0; CHECK(getpriority(77, 0) == -1 && errno == EINVAL);
    errno = 0; CHECK(setpriority(PRIO_PROCESS, 99999999, 0) == -1 && errno == ESRCH);
    errno = 0; CHECK(getpriority(PRIO_PROCESS, 99999999) == -1 && errno == ESRCH);
    errno = 0; CHECK(setpriority(PRIO_USER, 54321, 0) == -1 && errno == ESRCH);

    /* Raw system call convention: 20 - nice. */
    CHECK(setpriority(PRIO_PROCESS, 0, 4) == 0);
    CHECK(syscall(SYS_getpriority, PRIO_PROCESS, 0) == 16);
    CHECK(setpriority(PRIO_PROCESS, 0, 0) == 0);

    /* Per thread: a thread's setpriority leaves the main thread alone; a thread inherits its creator's nice. */
    CHECK(setpriority(PRIO_PROCESS, 0, 6) == 0);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, thr_self_nice, NULL) == 0);
    pthread_join(th, NULL);
    thr_main_nice_after = getnice(PRIO_PROCESS, getpid());
    CHECK(thr_inherited == 6);
    CHECK(thr_seen_nice == 11);
    CHECK(thr_main_nice_after == 6);
    CHECK(setpriority(PRIO_PROCESS, 0, 0) == 0);

    /* fork inherits; PRIO_PGRP / PRIO_USER reach children.  Done in a private process group and, if privilege can be
     * dropped, as uid 1000, so that nothing outside this test (init, the other tests) is touched. */
    CHECK(setpriority(PRIO_PROCESS, 0, 7) == 0);
    int st = 0;
    pid_t m = fork();
    if (m == 0) {
        int fail = 0;
#define MCHECK(c) do { if (!(c)) { printf("t_nice: group test failed: %s (line %d, errno %d)\n", #c, __LINE__, errno); fail++; } } while (0)
        setpgid(0, 0);
        int dropped = geteuid() == 0 && setresuid(1000, 1000, 1000) == 0;
        int pfd[2]; if (pipe(pfd)) _exit(98);
        pid_t c = fork();
        if (c == 0) {
            close(pfd[1]);
            char b; read(pfd[0], &b, 1);
            _exit(getnice(PRIO_PROCESS, 0) + 20);
        }
        close(pfd[0]);
        usleep(20000);
        MCHECK(getnice(PRIO_PROCESS, c) == 7);                 /* inherited */
        MCHECK(setpriority(PRIO_PGRP, 0, 9) == 0);             /* us and the child (same group) */
        MCHECK(getnice(PRIO_PROCESS, c) == 9);
        MCHECK(getnice(PRIO_PROCESS, 0) == 9);
        MCHECK(getnice(PRIO_PGRP, 0) == 9);
        MCHECK(getnice(PRIO_PGRP, getpid()) == 9);
        if (dropped) {
            MCHECK(setpriority(PRIO_USER, 0, 12) == 0);
            MCHECK(getnice(PRIO_PROCESS, c) == 12);
            MCHECK(getnice(PRIO_USER, 1000) == 12);
        }
        write(pfd[1], "x", 1); close(pfd[1]);
        int cst = 0; waitpid(c, &cst, 0);
        MCHECK(WIFEXITED(cst) && WEXITSTATUS(cst) == (dropped ? 32 : 29));
        _exit(fail ? 1 : (dropped ? 0 : 100));
    }
    waitpid(m, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 100) printf("t_nice: PRIO_USER part skipped (cannot drop privilege)\n");
    else CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(getnice(PRIO_PROCESS, 0) == 7);                      /* the group call did not reach us */
    CHECK(setpriority(PRIO_PROCESS, 0, 0) == 0);

    /* execve keeps nice and policy. */
    pid_t c;
    char self[256]; ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n > 0) {
        self[n] = 0;
        c = fork();
        if (c == 0) {
            struct sched_param sp = { 0 };
            setpriority(PRIO_PROCESS, 0, 7);
            sched_setscheduler(0, SCHED_BATCH, &sp);
            execl(self, self, "--report", (char *)NULL);
            _exit(200);
        }
        waitpid(c, &st, 0);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == (27 | 64));
    } else
        printf("t_nice: /proc/self/exe unreadable, exec inheritance skipped\n");
}

static void test_sched_api(void)
{
    struct sched_param sp = { 0 };
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    CHECK(sched_setscheduler(0, SCHED_BATCH, &sp) == 0);
    CHECK(sched_getscheduler(0) == SCHED_BATCH);
    CHECK(sched_setscheduler(0, SCHED_IDLE, &sp) == 0);
    CHECK(sched_getscheduler(0) == SCHED_IDLE);
    CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == 0);
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    errno = 0; CHECK(sched_setscheduler(0, 99, &sp) == -1 && errno == EINVAL);
    sp.sched_priority = 5;
    errno = 0; CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == -1 && errno == EINVAL);
    errno = 0; CHECK(sched_setscheduler(0, SCHED_FIFO, &sp) == -1 && errno == EPERM);   /* refused: no RT throttling */
    sp.sched_priority = 500;
    errno = 0; CHECK(sched_setscheduler(0, SCHED_FIFO, &sp) == -1 && errno == EINVAL);
    sp.sched_priority = 0;
    errno = 0; CHECK(sched_setparam(0, &sp) == 0);
    sp.sched_priority = 3;
    errno = 0; CHECK(sched_setparam(0, &sp) == -1 && errno == EINVAL);
    CHECK(sched_getparam(0, &sp) == 0 && sp.sched_priority == 0);
    errno = 0; CHECK(sched_getscheduler(99999999) == -1 && errno == ESRCH);
    errno = 0; CHECK(sched_getscheduler(-1) == -1 && errno == EINVAL);
    CHECK(sched_get_priority_min(SCHED_OTHER) == 0 && sched_get_priority_max(SCHED_OTHER) == 0);
    CHECK(sched_get_priority_min(SCHED_BATCH) == 0 && sched_get_priority_max(SCHED_IDLE) == 0);
    CHECK(sched_get_priority_min(SCHED_FIFO) == 1 && sched_get_priority_max(SCHED_RR) == 99);
    errno = 0; CHECK(sched_get_priority_max(77) == -1 && errno == EINVAL);

    struct sattr a;
    CHECK(sattr_get(0, &a) == 0 && a.policy == SCHED_OTHER && a.nice == 0 && a.size >= 48);
    CHECK(sattr_set(0, SCHED_BATCH, -3, 0) == 0);
    CHECK(sattr_get(0, &a) == 0 && a.policy == SCHED_BATCH && a.nice == -3);
    CHECK(getnice(PRIO_PROCESS, 0) == -3);
    CHECK(sattr_set(0, SCHED_OTHER, 4, 1 /* RESET_ON_FORK */) == 0);
    CHECK(sched_getscheduler(0) == (SCHED_OTHER | 0x40000000));
    CHECK(sattr_get(0, &a) == 0 && a.nice == 4 && (a.flags & 1));
    errno = 0; CHECK(sattr_set(0, SCHED_OTHER, 40, 0) == -1 && errno == EINVAL);
    errno = 0; CHECK(sattr_set(0, 77, 0, 0) == -1 && errno == EINVAL);
    errno = 0; CHECK(sattr_set(0, SCHED_FIFO, 0, 0) == -1);
    errno = 0; CHECK(sattr_set(0, SCHED_OTHER, 0, 0x8000) == -1 && errno == EINVAL);
    CHECK(sattr_set(0, SCHED_OTHER, 0, 0) == 0);
    CHECK(getnice(PRIO_PROCESS, 0) == 0 && sched_getscheduler(0) == SCHED_OTHER);

    int cpu = sched_getcpu(), ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    CHECK(cpu >= 0 && cpu < ncpu);
    unsigned c2 = 99999, node = 99999;
    CHECK(syscall(SYS_getcpu, &c2, &node, NULL) == 0 && c2 < (unsigned)ncpu);
}

static void test_unprivileged(void)
{
    if (geteuid() != 0) { printf("t_nice: not root, permission test uses current uid\n"); }
    int pfd[2]; REQUIRE(pipe(pfd) == 0);
    pid_t parent = getpid();
    pid_t c = fork();
    if (c == 0) {
        int ok = 1;
        if (geteuid() == 0 && setresuid(1000, 1000, 1000) != 0) _exit(100);   /* cannot drop: skip */
        struct sched_param sp = { 0 };
        setpriority(PRIO_PROCESS, 0, 2) == 0 || (ok = 0);                     /* raising nice is fine */
        errno = 0; if (!(setpriority(PRIO_PROCESS, 0, 1) == -1 && errno == EACCES)) ok = 0;   /* lowering is not */
        errno = 0; if (!(setpriority(PRIO_PROCESS, parent, 5) == -1 && errno == EPERM)) ok = 0; /* other user's process */
        errno = 0; if (!(sched_setscheduler(parent, SCHED_IDLE, &sp) == -1 && errno == EPERM)) ok = 0;
        if (sched_setscheduler(0, SCHED_IDLE, &sp) != 0) ok = 0;              /* own thread to IDLE is allowed */
        errno = 0; if (!(sched_setscheduler(0, SCHED_OTHER, &sp) == -1 && errno == EPERM)) ok = 0; /* and back is not */
        _exit(ok ? 0 : 101);
    }
    close(pfd[0]); close(pfd[1]);
    int st = 0; waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 100)
        printf("t_nice: cannot drop privilege here, unprivileged checks skipped\n");
    else
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

/* --- 3. CPU shares ----------------------------------------------------------------------------------------- */

#define MAXH 4
struct hog { int nice, policy; volatile uint64_t count; int cpu; pthread_t th; };
static volatile int go, stop_all;

static void *hog_main(void *arg)
{
    struct hog *h = arg;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(h->cpu, &set);
    sched_setaffinity(0, sizeof set, &set);
    struct sched_param sp = { 0 };
    if (h->policy != SCHED_OTHER) sched_setscheduler(0, h->policy, &sp);
    setpriority(PRIO_PROCESS, gettid_(), h->nice);
    while (!go) sched_yield();
    uint64_t n = 0;
    while (!stop_all) { n++; h->count = n; }
    return NULL;
}

static void run_hogs(struct hog *hs, int n, double secs)
{
    go = 0; stop_all = 0;
    for (int i = 0; i < n; i++) { hs[i].count = 0; REQUIRE(pthread_create(&hs[i].th, NULL, hog_main, &hs[i]) == 0); }
    usleep(60000);                 /* all have set their nice values and wait for the flag */
    go = 1;
    double t0 = now();
    while (now() - t0 < secs) usleep(20000);
    stop_all = 1;
    for (int i = 0; i < n; i++) pthread_join(hs[i].th, NULL);
}


static void shares(const char *what, int cpu, int n, int *nice, int *policy, double secs, double *r)
{
    struct hog hs[MAXH];
    for (int i = 0; i < n; i++) { hs[i].nice = nice[i]; hs[i].policy = policy[i]; hs[i].cpu = cpu; }
    run_hogs(hs, n, secs);
    uint64_t tot = 0; for (int i = 0; i < n; i++) tot += hs[i].count;
    printf("t_nice: %-28s", what);
    for (int i = 0; i < n; i++) { r[i] = (double)hs[i].count / (double)(tot ? tot : 1); printf(" %5.1f%%", 100 * r[i]); }
    printf("\n");
}

static volatile uint64_t work_sink;
static double timed_work(uint64_t iters)
{
    double t0 = now();
    uint64_t x = 1;
    for (uint64_t i = 0; i < iters; i++) { x = x * 6364136223846793005ULL + 1442695040888963407ULL; }
    work_sink = x;
    return now() - t0;
}

struct wk { uint64_t iters; double t; int cpu; };
static void *work_main(void *a)
{
    struct wk *w = a;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(w->cpu, &set);
    sched_setaffinity(0, sizeof set, &set);
    while (!go) sched_yield();
    w->t = timed_work(w->iters);
    return NULL;
}

static double work_with(int hog_nice, int with_hog, uint64_t iters, int cpu)
{
    struct hog h = { .nice = hog_nice, .policy = SCHED_OTHER, .cpu = cpu };
    struct wk w = { .iters = iters, .cpu = cpu };
    pthread_t tw;
    go = 0; stop_all = 0;
    if (with_hog) pthread_create(&h.th, NULL, hog_main, &h);
    pthread_create(&tw, NULL, work_main, &w);
    usleep(60000);
    go = 1;
    pthread_join(tw, NULL);
    stop_all = 1;
    if (with_hog) pthread_join(h.th, NULL);
    return w.t;
}

static volatile int sl_stop;
static double sl_lat[200]; static int sl_n;
static void *sleeper_main(void *a)
{
    int cpu = *(int *)a;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof set, &set);
    while (!sl_stop && sl_n < 200) {
        double t0 = now();
        struct timespec ts = { 0, 2000000 };            /* 2 ms */
        nanosleep(&ts, NULL);
        double lat = now() - t0 - 0.002;
        sl_lat[sl_n++] = lat < 0 ? 0 : lat;
        /* a little work, as an interactive thread would do */
        timed_work(20000);
    }
    return NULL;
}

static int cmp_d(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return x < y ? -1 : x > y; }

static void test_shares(void)
{
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int cpu = ncpu > 1 ? 1 : 0;       /* leave CPU 0 (timer tick, interrupts) to the controller where possible */
    double r[MAXH];
    int ni[MAXH], po[MAXH];

    ni[0] = 0; ni[1] = 0; po[0] = po[1] = SCHED_OTHER;
    shares("nice 0 vs 0", cpu, 2, ni, po, 0.6, r);
    CHECK(r[0] / r[1] > 0.7 && r[0] / r[1] < 1.43);

    ni[1] = 5;
    shares("nice 0 vs 5 (3.06x)", cpu, 2, ni, po, 0.6, r);
    CHECK(r[0] / r[1] > 2.0 && r[0] / r[1] < 4.5);

    ni[1] = 10;
    shares("nice 0 vs 10 (9.3x)", cpu, 2, ni, po, 0.6, r);
    CHECK(r[0] / r[1] > 5.0 && r[0] / r[1] < 17.0);

    ni[0] = -10; ni[1] = 0;
    shares("nice -10 vs 0 (9.3x)", cpu, 2, ni, po, 0.6, r);
    CHECK(r[0] > 0.85);

    ni[0] = 0; ni[1] = 19;
    shares("nice 0 vs 19 (1.4%)", cpu, 2, ni, po, 0.8, r);
    CHECK(r[1] < 0.06 && r[0] > 0.9);

    ni[0] = 0; ni[1] = 0; po[1] = SCHED_IDLE;
    shares("nice 0 vs SCHED_IDLE", cpu, 2, ni, po, 0.6, r);
    CHECK(r[1] < 0.03);

    po[1] = SCHED_BATCH;
    shares("nice 0 vs SCHED_BATCH", cpu, 2, ni, po, 0.6, r);
    CHECK(r[0] / r[1] > 0.7 && r[0] / r[1] < 1.43);

    /* three threads: 0, 0, 10: the two nice-0 threads split ~48% each */
    ni[0] = 0; ni[1] = 0; ni[2] = 10; po[0] = po[1] = po[2] = SCHED_OTHER;
    shares("nice 0, 0, 10", cpu, 3, ni, po, 0.6, r);
    CHECK(r[2] < 0.15 && r[0] > 0.3 && r[1] > 0.3);

    /* A nice 19 hog costs a nice-0 worker little. */
    uint64_t iters = 40000000;
    double t_alone = work_with(19, 0, iters, cpu);
    iters = (uint64_t)(iters * 0.4 / (t_alone > 0.001 ? t_alone : 0.001));   /* about 0.4 s of work */
    t_alone = work_with(19, 0, iters, cpu);
    double t_hog = work_with(19, 1, iters, cpu);
    printf("t_nice: worker alone %.3f s, with a nice-19 hog on its CPU %.3f s (+%.1f%%)\n", t_alone, t_hog, 100 * (t_hog / t_alone - 1));
    CHECK(t_hog < t_alone * 1.15);

    /* A sleeper that wakes every 2 ms among three nice-0 hogs on its CPU. */
    struct hog hs[3];
    go = 0; stop_all = 0; sl_stop = 0; sl_n = 0;
    for (int i = 0; i < 3; i++) { hs[i].nice = 0; hs[i].policy = SCHED_OTHER; hs[i].cpu = cpu; hs[i].count = 0; pthread_create(&hs[i].th, NULL, hog_main, &hs[i]); }
    pthread_t ts; pthread_create(&ts, NULL, sleeper_main, &cpu);
    usleep(60000); go = 1;
    pthread_join(ts, NULL);
    stop_all = 1;
    for (int i = 0; i < 3; i++) pthread_join(hs[i].th, NULL);
    qsort(sl_lat, sl_n, sizeof sl_lat[0], cmp_d);
    double med = sl_lat[sl_n / 2], p90 = sl_lat[sl_n * 9 / 10];
    printf("t_nice: sleeper among 3 hogs: %d wake-ups, latency median %.2f ms, p90 %.2f ms\n", sl_n, med * 1e3, p90 * 1e3);
    CHECK(sl_n >= 50);
    CHECK(med < 0.006);
    CHECK(p90 < 0.030);
}

/* A pinned thread never runs elsewhere, even with CPUs oversubscribed by unpinned threads. */
static volatile int pin_stop;
static void *pin_noise(void *a) { (void)a; uint64_t n = 0; while (!pin_stop) n++; return (void *)(uintptr_t)n; }
static volatile int pin_bad[2], pin_loops[2];
static void *pin_main(void *a)
{
    long k = (long)a;
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int target = ncpu - 1 - (int)k;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(target, &set);
    sched_setaffinity(0, sizeof set, &set);
    while (!pin_stop) {
        unsigned c = 999;
        syscall(SYS_getcpu, &c, NULL, NULL);
        if ((int)c != target || sched_getcpu() != target) pin_bad[k]++;
        pin_loops[k]++;
        if (pin_loops[k] % 64 == 0) usleep(300);       /* sleep and wake again: the wake-up must not migrate it either */
    }
    return NULL;
}

static void test_pin(void)
{
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    pthread_t noise[7], pin[2];
    pin_stop = 0;
    for (int i = 0; i < 7; i++) pthread_create(&noise[i], NULL, pin_noise, NULL);
    int np = ncpu > 1 ? 2 : 1;
    for (long k = 0; k < np; k++) pthread_create(&pin[k], NULL, pin_main, (void *)k);
    double t0 = now();
    while (now() - t0 < 1.0) usleep(20000);
    pin_stop = 1;
    for (int k = 0; k < np; k++) pthread_join(pin[k], NULL);
    for (int i = 0; i < 7; i++) pthread_join(noise[i], NULL);
    printf("t_nice: pinned threads: %d / %d getcpu samples on the wrong CPU (7 competing threads, %d CPUs)\n",
           pin_bad[0] + pin_bad[1], pin_loops[0] + pin_loops[1], ncpu);
    CHECK(pin_bad[0] == 0 && pin_bad[1] == 0);
    CHECK(pin_loops[0] > 100);
}

/* --- 4. /proc ------------------------------------------------------------------------------------------------ */

static int read_file(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    return (int)r;
}

/* Field n (1-based) of a stat line, after the ")" of the command name. */
static long stat_field(const char *s, int n)
{
    const char *p = strrchr(s, ')');
    if (!p) return -1;
    p += 2;                                  /* now at field 3 */
    for (int f = 3; f < n; f++) { p = strchr(p, ' '); if (!p) return -1; p++; }
    return strtol(p, NULL, 10);
}

static void test_proc(void)
{
    char buf[4096];
    CHECK(setpriority(PRIO_PROCESS, 0, 4) == 0);
    CHECK(read_file("/proc/self/stat", buf, sizeof buf) > 0);
    CHECK(stat_field(buf, 19) == 4);
    CHECK(stat_field(buf, 18) == 24);
    CHECK(stat_field(buf, 20) >= 1);
    CHECK(setpriority(PRIO_PROCESS, 0, 0) == 0);

    /* utime + stime grow while we compute (clock ticks, 100 Hz). */
    read_file("/proc/self/stat", buf, sizeof buf);
    long c0 = stat_field(buf, 14) + stat_field(buf, 15);
    timed_work(250000000);                   /* ~0.3-1 s */
    read_file("/proc/self/stat", buf, sizeof buf);
    long c1 = stat_field(buf, 14) + stat_field(buf, 15);
    CHECK(c1 - c0 >= 10);

    /* /proc/PID/task: one entry per thread, with stat; the pinned thread's mask shows in Cpus_allowed_list. */
    char path[128];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", gettid_());
    CHECK(read_file(path, buf, sizeof buf) > 0);
    snprintf(path, sizeof path, "/proc/self/task/%d/status", gettid_());
    CHECK(read_file(path, buf, sizeof buf) > 0 && strstr(buf, "Cpus_allowed_list:") != NULL);

    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    cpu_set_t set, old; CPU_ZERO(&set); CPU_SET(ncpu - 1, &set);
    sched_getaffinity(0, sizeof old, &old);
    CHECK(sched_setaffinity(0, sizeof set, &set) == 0);
    snprintf(path, sizeof path, "/proc/self/task/%d/status", gettid_());
    CHECK(read_file(path, buf, sizeof buf) > 0);
    char want[64]; snprintf(want, sizeof want, "Cpus_allowed_list:\t%d\n", ncpu - 1);
    CHECK(strstr(buf, want) != NULL);
    /* record the CPU in a loop: must always be the pinned one (single-threaded here; see t_smp_pin for the rest) */
    int bad = 0;
    for (int i = 0; i < 2000; i++) { if (sched_getcpu() != ncpu - 1) bad++; if (i % 50 == 0) usleep(1000); }
    CHECK(bad == 0);
    sched_setaffinity(0, sizeof old, &old);
    CHECK(read_file("/proc/self/status", buf, sizeof buf) > 0);
    snprintf(want, sizeof want, ncpu == 1 ? "Cpus_allowed_list:\t0\n" : "Cpus_allowed_list:\t0-%d\n", ncpu - 1);
    CHECK(strstr(buf, want) != NULL);

    CHECK(read_file("/proc/stat", buf, sizeof buf) > 0 && strncmp(buf, "cpu ", 4) == 0);
    CHECK(read_file("/proc/loadavg", buf, sizeof buf) > 0);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--report") == 0) return report_mode();
    TEST_INIT("t_nice");
    test_priority_api();
    test_sched_api();
    test_unprivileged();
    test_proc();
    test_pin();
    test_shares();
    if (t_failures == 0) printf("t_nice: all passed\n");
    return t_failures ? 1 : 0;
}
