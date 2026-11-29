/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Priority benchmark: NCPU busy-loop processes (nice 0) compete with a 2-thread CPU-bound workload that runs at
 * nice 0, -10 and 19 (and, for reference, alone).  Reports workload iterations per second (millions) per
 * configuration, the way the AI-service measurement did with llama-server (decode tok/s, 2 threads, 8 hogs).
 *
 *   t_prio_bench [secs [reps [threads]]]       or  pbench=SECS:REPS[:THREADS] on the kernel command line
 * Without arguments: a short sanity run (nice -10 must not be slower than nice 0 under load).  Works on Linux too.
 * Output lines: "PBENCH <config> <Miter/s> <hog Miter/s>" per repetition and "PBENCH_MEDIAN <config> <Miter/s>".
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile int stop_flag;
static volatile uint64_t sink;

static double now(void)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

struct wt { int nice; uint64_t iters; };

static void *worker(void *a)
{
    struct wt *w = a;
    if (w->nice) setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), w->nice);
    double x = 1.0; uint64_t n = 0;
    while (!stop_flag) {
        for (int i = 0; i < 100000; i++) x = x * 1.0000001 + 0.5 / (x + 1.0);
        n += 100000;
        w->iters = n;
    }
    sink = (uint64_t)x;
    return NULL;
}

/* One configuration: hogs (processes, nice 0) + `nt` worker threads at `nice`; returns Miter/s of the workload. */
static double run_cfg(int nhogs, int nt, int nice, double secs, double *hog_rate)
{
    pid_t hogs[64];
    uint64_t *ctr = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memset(ctr, 0, 4096);
    for (int i = 0; i < nhogs; i++) {
        hogs[i] = fork();
        if (hogs[i] == 0) {
            uint64_t n = 0;
            for (;;) { for (volatile int k = 0; k < 100000; k++) ; n += 100000; ctr[i] = n; }
        }
    }
    usleep(200000);
    stop_flag = 0;
    pthread_t th[8]; struct wt w[8];
    for (int i = 0; i < nt; i++) { w[i].nice = nice; w[i].iters = 0; pthread_create(&th[i], NULL, worker, &w[i]); }
    uint64_t h0 = 0; for (int i = 0; i < nhogs; i++) h0 += ctr[i];
    double t0 = now();
    while (now() - t0 < secs) usleep(10000);
    stop_flag = 1;
    double dt = now() - t0;
    uint64_t total = 0;
    for (int i = 0; i < nt; i++) { pthread_join(th[i], NULL); total += w[i].iters; }
    uint64_t h1 = 0; for (int i = 0; i < nhogs; i++) h1 += ctr[i];
    for (int i = 0; i < nhogs; i++) { kill(hogs[i], SIGKILL); waitpid(hogs[i], NULL, 0); }
    munmap(ctr, 4096);
    *hog_rate = nhogs ? (double)(h1 - h0) / dt / 1e6 : 0;
    return (double)total / dt / 1e6;
}

static int cmp(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return x < y ? -1 : x > y; }

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    double secs = 0; int reps = 1, nt = 2;
    if (argc > 1) { secs = atof(argv[1]); if (argc > 2) reps = atoi(argv[2]); if (argc > 3) nt = atoi(argv[3]); }
    else {
        char cl[2048] = "";
        int fd = open("/proc/cmdline", O_RDONLY);
        if (fd >= 0) { ssize_t r = read(fd, cl, sizeof cl - 1); if (r > 0) cl[r] = 0; close(fd); }
        char *p = strstr(cl, "pbench=");
        if (p) { double s; int r = 1, t = 2; if (sscanf(p + 7, "%lf:%d:%d", &s, &r, &t) >= 1) { secs = s; reps = r; nt = t; } }
    }
    int quick = secs == 0;
    if (quick) secs = 0.5;
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu > 32) ncpu = 32;
    printf("PBENCH_INFO cpus=%d hogs=%d worker_threads=%d secs=%.1f reps=%d\n", ncpu, ncpu, nt, secs, reps);
    struct { const char *name; int hogs, nice; } cfg[] = {
        { "alone", 0, 0 }, { "hog_nice0", 1, 0 }, { "hog_nice-10", 1, -10 }, { "hog_nice19", 1, 19 },
    };
    int ncfg = quick ? 3 : 4;
    double med[4], q[4] = { 0 };
    for (int c = 0; c < ncfg; c++) {
        if (quick && c == 0) { med[0] = 0; continue; }
        double v[16]; if (reps > 16) reps = 16;
        for (int r = 0; r < reps; r++) {
            double hr;
            v[r] = run_cfg(cfg[c].hogs ? ncpu : 0, nt, cfg[c].nice, secs, &hr);
            printf("PBENCH %s %.2f %.2f\n", cfg[c].name, v[r], hr);
        }
        qsort(v, reps, sizeof v[0], cmp);
        med[c] = v[reps / 2];
        printf("PBENCH_MEDIAN %s %.2f (min %.2f max %.2f)\n", cfg[c].name, med[c], v[0], v[reps - 1]);
    }
    (void)q;
    if (quick) {
        /* nice -10 under load must not be slower than nice 0 (on a kernel without nice they are equal: allow noise). */
        int ok = med[2] >= med[1] * 0.85;
        printf("t_prio_bench: %s (nice -10 %.2f vs nice 0 %.2f Miter/s)\n", ok ? "ok" : "FAILED", med[2], med[1]);
        return ok ? 0 : 1;
    }
    return 0;
}
