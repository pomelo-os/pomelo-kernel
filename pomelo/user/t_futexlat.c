/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Futex wake latency: N threads sleep in FUTEX_WAIT on one word, the main thread
 * wakes them all with one FUTEX_WAKE(N).  Per round we record (TSC) the time until
 * the first and the last thread runs again.  Also measures a timed wait
 * (FUTEX_WAIT with a 1 ms timeout) for the overshoot over the deadline.
 *
 *   t_futexlat [N-list e.g. 1,2,4,8] [rounds] [gap_us]       exit 0 = ran, 1 = sanity bound violated
 * Sanity bounds are generous (median last-wake < 5 ms, timed-wait overshoot median < 5 ms).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MAXT 16
static volatile uint32_t word;           /* futex word the sleepers wait on */
static volatile uint32_t asleep;         /* sleepers about to wait / waiting */
static volatile uint32_t stop;
static volatile uint64_t woke[MAXT];     /* TSC when thread i returned from the wait */
static uint32_t round_no;
static volatile int spin_ok;             /* enough CPUs for every thread to spin without system calls */

static long fx(volatile uint32_t *a, int op, uint32_t v, const struct timespec *ts)
{
    return syscall(SYS_futex, a, op | FUTEX_PRIVATE_FLAG, v, ts, NULL, 0);
}

static inline uint64_t tsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (uint64_t)hi << 32 | lo;
}

static void *sleeper(void *arg)
{
    long id = (long)arg;
    uint32_t seen = 0;
    while (!stop) {
        __atomic_add_fetch(&asleep, 1, __ATOMIC_SEQ_CST);
        while (__atomic_load_n(&word, __ATOMIC_ACQUIRE) == seen && !stop)
            fx(&word, FUTEX_WAIT, seen, NULL);
        woke[id] = tsc();
        seen = __atomic_load_n(&word, __ATOMIC_ACQUIRE);
        __atomic_add_fetch(&asleep, 1u << 16, __ATOMIC_SEQ_CST); /* "has run" in the high half */
        /* wait for the next round without system calls (they would queue on the kernel's big lock and
         * disturb the measurement) */
        while (__atomic_load_n(&asleep, __ATOMIC_SEQ_CST) >> 16 && !stop) {
            if (spin_ok) __asm__ volatile("pause"); else sched_yield();
        }
    }
    return NULL;
}

static int cmp(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static double pct(double *v, int n, int p)
{
    qsort(v, n, sizeof *v, cmp);
    return v[(n - 1) * p / 100];
}

/* The kernel has a one-shot timer for exact timeouts only where the CPU has a TSC-deadline timer. */
static int have_tscdl(void)
{
    char b[8192] = "";
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) return 0;
    size_t n = fread(b, 1, sizeof b - 1, f);
    fclose(f);
    b[n] = 0;
    return strstr(b, "tsc_deadline_timer") != NULL;
}

/* "fl.NAME=VALUE" on the kernel command line (init gets no arguments) */
static const char *cmdopt(const char *name)
{
    static char cl[1024];
    static char vals[8][64];
    static int nv;
    char *val = vals[nv++ & 7];
    char key[32];
    FILE *f = fopen("/proc/cmdline", "r");
    if (!f) return NULL;
    size_t n = fread(cl, 1, sizeof cl - 1, f);
    fclose(f);
    cl[n] = 0;
    snprintf(key, sizeof key, " fl.%s=", name);
    char *p = strstr(cl, key);
    if (!p) return NULL;
    sscanf(p + strlen(key), "%63s", val);
    return val;
}

int main(int argc, char **argv)
{
    const char *o;
    if ((o = cmdopt("n"))) { static char *av[4]; av[0] = argv[0]; av[1] = (char *)o; av[2] = (char *)(cmdopt("rounds") ?: "200"); av[3] = (char *)(cmdopt("gap") ?: "2000"); argv = av; argc = 4; }
    else if ((o = cmdopt("gap")) || (o = cmdopt("rounds"))) { static char *av[4]; av[0] = argv[0]; av[1] = (char *)"1,2,4,8"; av[2] = (char *)(cmdopt("rounds") ?: "200"); av[3] = (char *)(cmdopt("gap") ?: "2000"); argv = av; argc = 4; }
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    long gap_us = argc > 3 ? atol(argv[3]) : 2000; /* idle time before each wake (the work-ai benchmark used 2 ms) */
    int rc = 0, rounds = argc > 2 ? atoi(argv[2]) : 200;
    const char *list = argc > 1 ? argv[1] : "1,2,4,8";
    if (argc <= 1) rounds = 50; /* suite run: short */
    /* TSC frequency from CLOCK_MONOTONIC over 50 ms */
    struct timespec a, b, d = {0, 50000000};
    uint64_t c0 = tsc();
    clock_gettime(CLOCK_MONOTONIC, &a);
    nanosleep(&d, NULL);
    clock_gettime(CLOCK_MONOTONIC, &b);
    double secs = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    double us_per_tick = secs * 1e6 / (double)(tsc() - c0);
    printf("futexlat: tsc %.0f MHz, %d rounds, %ld cpus\n", 1.0 / us_per_tick, rounds, sysconf(_SC_NPROCESSORS_ONLN));

    for (const char *p = list; *p;) {
        int n = atoi(p);
        while (*p && *p != ',') p++;
        if (*p == ',') p++;
        if (n < 1 || n > MAXT) continue;
        pthread_t th[MAXT];
        word = 0; asleep = 0; stop = 0; round_no = 0; spin_ok = n < ncpu;
        for (long i = 0; i < n; i++) pthread_create(&th[i], NULL, sleeper, (void *)i);
        double *first = malloc(rounds * sizeof(double)), *last = malloc(rounds * sizeof(double)), *avg = malloc(rounds * sizeof(double)), *call = malloc(rounds * sizeof(double));
        for (int r = 0; r < rounds; r++) {
            while ((__atomic_load_n(&asleep, __ATOMIC_SEQ_CST) & 0xffff) != (uint32_t)n) { if (n < ncpu) __asm__ volatile("pause"); else sched_yield(); }
            struct timespec w = {0, gap_us * 1000L}; /* let them reach FUTEX_WAIT and the CPUs go idle */
            nanosleep(&w, NULL);
            __atomic_store_n(&asleep, 0, __ATOMIC_SEQ_CST);
            for (int i = 0; i < n; i++) woke[i] = 0;
            uint64_t t0 = tsc();
            __atomic_add_fetch(&word, 1, __ATOMIC_SEQ_CST);
            fx(&word, FUTEX_WAKE, n, NULL);
            call[r] = (double)(tsc() - t0) * us_per_tick;
            while ((__atomic_load_n(&asleep, __ATOMIC_SEQ_CST) >> 16) != (uint32_t)n) {
                if (n < ncpu) __asm__ volatile("pause"); else sched_yield();
            }
            uint64_t mn = ~0ull, mx = 0;
            for (int i = 0; i < n; i++) { if (woke[i] < mn) mn = woke[i]; if (woke[i] > mx) mx = woke[i]; }
            first[r] = (double)(mn - t0) * us_per_tick;
            last[r] = (double)(mx - t0) * us_per_tick;
            double sum = 0;
            for (int i = 0; i < n; i++) sum += (double)(woke[i] - t0) * us_per_tick;
            avg[r] = sum / n;
            __atomic_store_n(&asleep, 0, __ATOMIC_SEQ_CST); /* release the sleepers into the next round */
        }
        double mxl = 0;
        for (int r = 0; r < rounds; r++) if (last[r] > mxl) mxl = last[r];
        double f50 = pct(first, rounds, 50), l50 = pct(last, rounds, 50), l90 = pct(last, rounds, 90);
        double a50 = pct(avg, rounds, 50), c50 = pct(call, rounds, 50);
        printf("futexlat: N=%d gap=%ldus first_med=%.1f avg_med=%.1f last_med=%.1f last_p90=%.1f last_max=%.1f wake_call=%.1f (us)\n", n, gap_us, f50, a50, l50, l90, mxl, c50);
        if (l50 > 5000) { printf("futexlat: FAIL median %.1f us too slow\n", l50); rc = 1; }
        stop = 1;
        __atomic_add_fetch(&word, 1, __ATOMIC_SEQ_CST);
        fx(&word, FUTEX_WAKE, MAXT, NULL);
        __atomic_store_n(&asleep, 0, __ATOMIC_SEQ_CST);
        for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
        free(first); free(last); free(avg); free(call);
    }

    /* timed waits: 1 ms timeout, how late do we return? */
    {
        static uint32_t dummy;
        int cnt = 100;
        double *over = malloc(cnt * sizeof(double));
        for (int i = 0; i < cnt; i++) {
            struct timespec t1, t2, to = {0, 1000000};
            clock_gettime(CLOCK_MONOTONIC, &t1);
            fx(&dummy, FUTEX_WAIT, 0, &to);
            clock_gettime(CLOCK_MONOTONIC, &t2);
            over[i] = ((t2.tv_sec - t1.tv_sec) * 1e9 + (t2.tv_nsec - t1.tv_nsec)) / 1e3 - 1000.0;
        }
        double o50 = pct(over, cnt, 50), o90 = pct(over, cnt, 90), omax = over[cnt - 1];
        printf("futexlat: timed 1ms wait overshoot med=%.1f us p90=%.1f us max=%.1f us\n", o50, o90, omax);
        if (o50 < -100 || (o50 > 5000 && have_tscdl())) { printf("futexlat: FAIL timed wait overshoot\n"); rc = 1; }
        /* nanosleep 200 us */
        for (int i = 0; i < cnt; i++) {
            struct timespec t1, t2, to = {0, 200000};
            clock_gettime(CLOCK_MONOTONIC, &t1);
            nanosleep(&to, NULL);
            clock_gettime(CLOCK_MONOTONIC, &t2);
            over[i] = ((t2.tv_sec - t1.tv_sec) * 1e9 + (t2.tv_nsec - t1.tv_nsec)) / 1e3 - 200.0;
        }
        o50 = pct(over, cnt, 50); o90 = pct(over, cnt, 90); omax = over[cnt - 1];
        printf("futexlat: nanosleep 200us overshoot med=%.1f us p90=%.1f us max=%.1f us\n", o50, o90, omax);
        free(over);
    }
    {   /* kernel diagnostics (boot with diag=1): where the big kernel lock was held */
        FILE *f = fopen("/proc/pomelo_syscalls", "r");
        char line[256];
        int n = 0;
        if (f && fgets(line, sizeof line, f) && !strstr(line, "off")) {
            do printf("futexlat: diag: %s", line); while (++n < 24 && fgets(line, sizeof line, f));
        }
        if (f) fclose(f);
    }
    printf("futexlat: %s\n", rc ? "FAILED" : "done");
    return rc;
}
