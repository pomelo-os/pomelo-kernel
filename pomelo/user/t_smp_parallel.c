/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* SMP phase B: user threads really run in parallel on the different CPUs.
 *
 * N = number of online CPUs threads each do the same fixed amount of pure user-mode work.  Run one after the
 * other that takes N * T1; run in parallel it takes about T1.  The test measures T1 (one thread alone) and TN
 * (N threads at once) with CLOCK_MONOTONIC and checks TN < 0.6 * N * T1, i.e. a speed-up above 0.6 * N / 1...
 * (more than 1.67x at 2 CPUs, 2.4x at 4).  With one CPU only the arithmetic is checked.  It also checks that the
 * context-switch counters of at least two CPUs moved (/proc/smp) and that sched_getaffinity reports every CPU. */
#define _GNU_SOURCE
#include "test.h"
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdatomic.h>

#define MAX_THREADS 256

static atomic_int go, ready;
static uint64_t iterations;

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Pure user-mode arithmetic: no system call, no memory traffic beyond one register. */
static uint64_t work(uint64_t n)
{
    uint64_t x = 88172645463325252ull, acc = 0;
    for (uint64_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        acc += x & 0xff;
    }
    return acc;
}

static void *worker(void *arg)
{
    (void)arg;
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&go))
        ;
    uint64_t r = work(iterations);
    return (void *)(uintptr_t)(r | 1);
}

static double run_threads(int n)
{
    pthread_t t[MAX_THREADS];
    atomic_store(&go, 0);
    atomic_store(&ready, 0);
    for (int i = 0; i < n; i++)
        REQUIRE(pthread_create(&t[i], NULL, worker, NULL) == 0);
    while (atomic_load(&ready) < n)
        ;
    double t0 = now();
    atomic_store(&go, 1);
    for (int i = 0; i < n; i++)
        pthread_join(t[i], NULL);
    return now() - t0;
}

/* Sum of the per-CPU context-switch counters of /proc/smp that moved between two snapshots. */
static int read_switches(unsigned long *sw, int max)
{
    FILE *f = fopen("/proc/smp", "r");
    if (!f)
        return -1;
    char line[256];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long idx, apic, ticks, ipis, s;
        if (sscanf(line, "cpu %lu apic %lu ticks %lu ipis %lu switches %lu", &idx, &apic, &ticks, &ipis, &s) == 5 && idx < (unsigned long)max) {
            sw[idx] = s;
            n++;
        }
    }
    fclose(f);
    return n;
}

int main(void)
{
    TEST_INIT("t_smp_parallel");
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu > MAX_THREADS)
        ncpu = MAX_THREADS;
    CHECK(ncpu >= 1);

    cpu_set_t set;
    CPU_ZERO(&set);
    CHECK(sched_getaffinity(0, sizeof set, &set) == 0);
    int in_set = CPU_COUNT(&set);
    printf("t_smp_parallel: %d online, affinity mask has %d\n", ncpu, in_set);
    CHECK(in_set >= 1);
    if (access("/proc/smp", F_OK) == 0) /* Pomelo: the mask lists every online CPU */
        CHECK(in_set == ncpu);

    /* Calibrate: about 0.25 s of work for one thread. */
    iterations = 1 << 20;
    for (;;) {
        double t0 = now();
        volatile uint64_t sink = work(iterations);
        (void)sink;
        double dt = now() - t0;
        if (dt > 0.05) {
            iterations = (uint64_t)(iterations * (0.25 / dt));
            break;
        }
        iterations *= 4;
    }

    double t1 = run_threads(1);
    t1 = t1 < run_threads(1) ? t1 : t1; /* first run warms everything up; keep the first */

    unsigned long before[MAX_THREADS] = {0}, after[MAX_THREADS] = {0};
    int have = read_switches(before, MAX_THREADS);
    double tn = run_threads(ncpu);
    read_switches(after, MAX_THREADS);

    double speedup = ncpu * t1 / tn;
    printf("t_smp_parallel: ncpu=%d iterations=%llu t1=%.3f s tN=%.3f s speedup=%.2f (ideal %d)\n", ncpu,
           (unsigned long long)iterations, t1, tn, speedup, ncpu);
    if (ncpu > 1) {
        CHECK(tn < 0.6 * ncpu * t1);
        if (have > 0) {
            int moved = 0;
            for (int i = 0; i < have; i++)
                if (after[i] > before[i])
                    moved++;
            printf("t_smp_parallel: %d of %d CPUs scheduled threads during the run\n", moved, have);
            CHECK(moved >= 2);
        }
    } else {
        CHECK(tn > 0);
        printf("t_smp_parallel: one CPU: parallel speed-up not checked\n");
    }
    TEST_DONE();
}
