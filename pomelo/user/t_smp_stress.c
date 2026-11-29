/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* SMP phase B stress: several threads that really run on different CPUs hammer futexes, pipes, mmap/munmap/mprotect
 * and fork/wait at the same time, while another group burns CPU in user mode.  Any lost wake-up, missed TLB
 * shoot-down (a stale mapping would read another thread's data) or lock bug shows up as a wrong count, a hang
 * (the harness times out) or a kernel panic. */
#define _GNU_SOURCE
#include "test.h"
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/syscall.h>

#define ROUNDS_PIPE 1500
#define ROUNDS_MMAP 300
#define ROUNDS_FORK 25
#define ROUNDS_FUTEX 1500

static atomic_int stop;
static atomic_long failures;

/* --- futex ping-pong between two threads -------------------------------------------------------------------- */
static atomic_int fx_word;

static long futex(atomic_int *w, int op, int val)
{
    return syscall(SYS_futex, w, op, val, NULL, NULL, 0);
}

static void *fx_a(void *arg)
{
    (void)arg;
    for (int i = 0; i < ROUNDS_FUTEX; i++) {
        while (atomic_load(&fx_word) != 0)
            futex(&fx_word, FUTEX_WAIT, 1);
        atomic_store(&fx_word, 1);
        futex(&fx_word, FUTEX_WAKE, 1);
    }
    return NULL;
}

static void *fx_b(void *arg)
{
    (void)arg;
    for (int i = 0; i < ROUNDS_FUTEX; i++) {
        while (atomic_load(&fx_word) != 1)
            futex(&fx_word, FUTEX_WAIT, 0);
        atomic_store(&fx_word, 0);
        futex(&fx_word, FUTEX_WAKE, 1);
    }
    return NULL;
}

/* --- pipe ping-pong: a counter goes back and forth, each side adds one ------------------------------------- */
static int p_ab[2], p_ba[2];

static void *pipe_a(void *arg)
{
    (void)arg;
    uint32_t v = 0;
    for (int i = 0; i < ROUNDS_PIPE; i++) {
        if (write(p_ab[1], &v, 4) != 4 || read(p_ba[0], &v, 4) != 4 || v != (uint32_t)(2 * i + 1)) {
            atomic_fetch_add(&failures, 1);
            break;
        }
        v++;
    }
    return NULL;
}

static void *pipe_b(void *arg)
{
    (void)arg;
    uint32_t v;
    for (int i = 0; i < ROUNDS_PIPE; i++) {
        if (read(p_ab[0], &v, 4) != 4) {
            atomic_fetch_add(&failures, 1);
            break;
        }
        v++;
        if (write(p_ba[1], &v, 4) != 4) {
            atomic_fetch_add(&failures, 1);
            break;
        }
    }
    return NULL;
}

/* --- mmap/munmap/mprotect churn with a stale-mapping check ---------------------------------------------- */
static void *mmap_churn(void *arg)
{
    long id = (long)arg;
    for (int i = 0; i < ROUNDS_MMAP; i++) {
        size_t len = 4096 * (1 + (i % 7));
        unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            atomic_fetch_add(&failures, 1);
            break;
        }
        for (size_t o = 0; o < len; o += 4096)
            p[o] = (unsigned char)(id + i);
        if (mprotect(p, len, PROT_READ) != 0)
            atomic_fetch_add(&failures, 1);
        for (size_t o = 0; o < len; o += 4096)
            if (p[o] != (unsigned char)(id + i))
                atomic_fetch_add(&failures, 1);
        munmap(p, len);
        /* A fresh mapping must be zero: a stale TLB entry or a reused frame would show old data. */
        unsigned char *q = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (q == MAP_FAILED) {
            atomic_fetch_add(&failures, 1);
            break;
        }
        for (size_t o = 0; o < len; o += 512)
            if (q[o] != 0)
                atomic_fetch_add(&failures, 1);
        munmap(q, len);
    }
    return NULL;
}

/* --- fork/wait while the other threads keep running (copy-on-write under parallel writers) ------------------- */
static volatile unsigned char shared_page[4096] __attribute__((aligned(4096)));

static void *fork_churn(void *arg)
{
    (void)arg;
    for (int i = 0; i < ROUNDS_FORK; i++) {
        shared_page[0] = (unsigned char)i;
        pid_t pid = fork();
        if (pid == 0) {
            shared_page[0] = 0xee; /* private copy: must not leak back */
            _exit(shared_page[0] == 0xee ? 0 : 1);
        }
        if (pid < 0) {
            atomic_fetch_add(&failures, 1);
            break;
        }
        int st = 0;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0 || shared_page[0] != (unsigned char)i)
            atomic_fetch_add(&failures, 1);
    }
    return NULL;
}

/* --- CPU burners ----------------------------------------------------------------------------------------- */
static void *burner(void *arg)
{
    (void)arg;
    uint64_t x = 1;
    while (!atomic_load(&stop))
        for (int i = 0; i < 100000; i++)
            x = x * 6364136223846793005ull + 1442695040888963407ull;
    return (void *)(uintptr_t)x;
}

int main(void)
{
    TEST_INIT("t_smp_stress");
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    REQUIRE(pipe(p_ab) == 0 && pipe(p_ba) == 0);

    pthread_t t[16];
    int n = 0;
    int burners = ncpu > 3 ? ncpu - 3 : 0; /* leave CPUs for the blocking threads: a woken thread would otherwise wait for a tick */
    pthread_t b[256];
    for (int i = 0; i < burners && i < 256; i++)
        REQUIRE(pthread_create(&b[i], NULL, burner, NULL) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, fx_a, NULL) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, fx_b, NULL) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, pipe_a, NULL) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, pipe_b, NULL) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, mmap_churn, (void *)1) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, mmap_churn, (void *)2) == 0);
    REQUIRE(pthread_create(&t[n++], NULL, fork_churn, NULL) == 0);
    for (int i = 0; i < n; i++) {
        pthread_join(t[i], NULL);
    }
    atomic_store(&stop, 1);
    for (int i = 0; i < burners && i < 256; i++)
        pthread_join(b[i], NULL);
    CHECK(atomic_load(&failures) == 0);
    printf("t_smp_stress: %d cpus, %d burner thread(s), failures=%ld\n", ncpu, burners, (long)atomic_load(&failures));
    TEST_DONE();
}
