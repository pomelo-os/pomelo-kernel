// SPDX-License-Identifier: GPL-2.0-only
// Static glibc program for the Cortex-A53 test (tools/arm64-a53-test.py): built with -march=armv8-a -moutline-atomics, so every
// atomic read-modify-write is a call into libgcc's __aarch64_* helper, which branches on __aarch64_have_lse_atomics (set at
// start-up from getauxval(AT_HWCAP) & HWCAP_ATOMICS).  On a CPU without LSE the flag must be 0, the helpers take their
// ldxr/stxr path, and the totals must come out right with several threads hammering the same words.  On QEMU's cortex-a53
// (no LSE) an LSE instruction would raise SIGILL, so a pass is also proof that none was executed.
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>

extern unsigned char __aarch64_have_lse_atomics __attribute__((visibility("hidden")));

#define NTHREADS 4
#define ITERS 200000

static volatile uint64_t counter, swapped, sticky;
static volatile uint32_t cas32;

static void *worker(void *arg)
{
    uintptr_t id = (uintptr_t)arg;
    for (int i = 0; i < ITERS; i++) {
        __atomic_fetch_add(&counter, 1, __ATOMIC_SEQ_CST);
        uint32_t old = __atomic_load_n(&cas32, __ATOMIC_RELAXED);
        while (!__atomic_compare_exchange_n(&cas32, &old, old + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            ;
        __atomic_exchange_n(&swapped, id, __ATOMIC_ACQ_REL);
        __atomic_fetch_or(&sticky, 1ull << id, __ATOMIC_RELAXED);
    }
    return 0;
}

int main(void)
{
    unsigned long hw = getauxval(AT_HWCAP);
    int lse_hwcap = !!(hw & (1ul << 8));   // HWCAP_ATOMICS
    printf("a53atomics: AT_HWCAP %#lx atomics=%d __aarch64_have_lse_atomics=%d\n", hw, lse_hwcap, __aarch64_have_lse_atomics);
    pthread_t t[NTHREADS];
    for (uintptr_t i = 0; i < NTHREADS; i++)
        if (pthread_create(&t[i], 0, worker, (void *)i)) { printf("a53atomics: FAIL pthread_create\n"); return 1; }
    for (int i = 0; i < NTHREADS; i++)
        pthread_join(t[i], 0);
    int ok = counter == (uint64_t)NTHREADS * ITERS && cas32 == (uint32_t)(NTHREADS * ITERS) && sticky == (1ull << NTHREADS) - 1 && swapped < NTHREADS;
    printf("a53atomics: counter %llu cas32 %u sticky %#llx (want %d %d %#llx)\n", (unsigned long long)counter, cas32,
           (unsigned long long)sticky, NTHREADS * ITERS, NTHREADS * ITERS, (1ull << NTHREADS) - 1);
    if (__aarch64_have_lse_atomics != lse_hwcap) { printf("a53atomics: FAIL the outline-atomics flag disagrees with AT_HWCAP\n"); return 1; }
    printf("a53atomics: %s (helpers took the %s path)\n", ok ? "ok" : "FAIL", __aarch64_have_lse_atomics ? "LSE" : "ldxr/stxr");
    return ok ? 0 : 1;
}
