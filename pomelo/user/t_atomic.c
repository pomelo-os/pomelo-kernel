/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Ubuntu's libatomic selects 16-byte atomic implementations with vmovdqa/vmovdqu (AVX) at run time.  The kernel must
 * enable AVX state (XCR0) for that to be safe: a CPU that advertises AVX in CPUID while the OS does not save YMM state
 * made it die with SIGILL (browser work, docs/CPU.md).  Dynamic program, -latomic, __int128 atomics from threads. */
#define _GNU_SOURCE
#include "test.h"
#include <pthread.h>

static __int128 shared __attribute__((aligned(16)));
static volatile long done_threads;

static void *worker(void *arg)
{
    long id = (long)arg;
    for (int i = 0; i < 20000; i++) {
        __int128 cur = __atomic_load_n(&shared, __ATOMIC_SEQ_CST);
        __int128 want = cur + ((__int128)1 << 64) + 1;
        if (__atomic_compare_exchange_n(&shared, &cur, want, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            continue;
        i--;
        (void)id;
    }
    __atomic_add_fetch(&done_threads, 1, __ATOMIC_SEQ_CST);
    return NULL;
}

int main(void)
{
    TEST_INIT("t_atomic");
    __int128 v = ((__int128)0x1122334455667788LL << 64) | 0x99aabbccddeeff00ULL;
    __atomic_store_n(&shared, v, __ATOMIC_SEQ_CST);
    __int128 r = __atomic_load_n(&shared, __ATOMIC_SEQ_CST);
    CHECK(r == v);
    __atomic_store_n(&shared, 0, __ATOMIC_SEQ_CST);
    pthread_t t[4];
    for (int i = 0; i < 4; i++)
        REQUIRE(pthread_create(&t[i], NULL, worker, (void *)(long)i) == 0);
    for (int i = 0; i < 4; i++)
        pthread_join(t[i], NULL);
    r = __atomic_load_n(&shared, __ATOMIC_SEQ_CST);
    CHECK((long long)r == 80000 && (long long)(r >> 64) == 80000);
    printf("t_atomic: 16-byte atomics through libatomic: %s\n", t_failures ? "FAILED" : "ok");
    return t_failures ? 1 : 0;
}
