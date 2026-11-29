/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Thread churn: many short-lived threads and concurrent malloc/free, to shake out
 * leaks of per-thread kernel state (stacks, futex queues, TLS areas). Sized for a
 * slow emulated CPU. */
#define _GNU_SOURCE
#include "test.h"
#include <pthread.h>
#include <sched.h>
#include <stdint.h>

#define CYCLES   100
#define CHURNERS 8
#define CHURN_ROUNDS 1500
#define SLOTS    32

static void *quick(void *arg)
{
    volatile char stack_use[2048];
    stack_use[0] = (char)(long)arg;
    stack_use[2047] = stack_use[0];
    return (void *)((long)arg + stack_use[2047] * 0);
}

static void stress_create_join(void)
{
    int bad = 0;
    for (long i = 0; i < CYCLES; i++) {
        pthread_t t;
        void *ret = NULL;
        if (pthread_create(&t, NULL, quick, (void *)i) != 0) {
            bad++;
            break;
        }
        if (pthread_join(t, &ret) != 0 || (long)ret != i)
            bad++;
    }
    CHECK(bad == 0);

    /* Batches that are alive together, and a batch of detached ones. */
    for (int round = 0; round < 5; round++) {
        pthread_t t[8];
        for (long i = 0; i < 8; i++)
            REQUIRE(pthread_create(&t[i], NULL, quick, (void *)i) == 0);
        for (long i = 0; i < 8; i++) {
            void *ret = NULL;
            if (pthread_join(t[i], &ret) != 0 || (long)ret != i)
                bad++;
        }
    }
    CHECK(bad == 0);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    for (long i = 0; i < 20; i++) {
        pthread_t t;
        if (pthread_create(&t, &attr, quick, (void *)i) != 0)
            bad++;
        if (i % 4 == 3)
            sleep_ms(2);                        /* lets them exit and their stacks be reused */
    }
    pthread_attr_destroy(&attr);
    CHECK(bad == 0);
    sleep_ms(20);
}

/* Each thread keeps a table of live blocks with a recognisable fill and checks
 * the fill before freeing: catches cross-thread heap corruption. */
static void *churn(void *arg)
{
    uint32_t seed = (uint32_t)(long)arg * 2654435761u + 1;
    unsigned char fill = (unsigned char)(0x10 + (long)arg);
    unsigned char *slot[SLOTS] = { 0 };
    size_t size[SLOTS] = { 0 };
    long errors = 0;

    for (int i = 0; i < CHURN_ROUNDS; i++) {
        seed = seed * 1664525u + 1013904223u;
        int k = (seed >> 8) % SLOTS;
        if (slot[k]) {
            if (slot[k][0] != fill || slot[k][size[k] - 1] != fill || slot[k][size[k] / 2] != fill)
                errors++;
            free(slot[k]);
            slot[k] = NULL;
        } else {
            /* Mostly small; now and then big enough to be an mmap of its own. */
            size_t n = (seed >> 16) % 100 == 0 ? 200000 + (seed >> 20) % 100000 : 16 + (seed >> 14) % 4000;
            slot[k] = malloc(n);
            if (!slot[k]) {
                errors++;
                continue;
            }
            size[k] = n;
            memset(slot[k], fill, n);
        }
        if (i % 200 == 0)
            sched_yield();
    }
    for (int k = 0; k < SLOTS; k++) {
        if (slot[k] && (slot[k][0] != fill || slot[k][size[k] - 1] != fill))
            errors++;
        free(slot[k]);
    }
    return (void *)errors;
}

static void stress_malloc(void)
{
    pthread_t t[CHURNERS];
    for (long i = 0; i < CHURNERS; i++)
        REQUIRE(pthread_create(&t[i], NULL, churn, (void *)i) == 0);
    for (int i = 0; i < CHURNERS; i++) {
        void *errors = (void *)1;
        CHECK(pthread_join(t[i], &errors) == 0);
        CHECK((long)errors == 0);
    }
}

/* Lock hand-offs: lots of futex wait/wake pairs. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static long token, passes;
#define PASSES 400

static void *passer(void *arg)
{
    long me = (long)arg;
    pthread_mutex_lock(&lock);
    while (passes < PASSES) {
        while (token != me && passes < PASSES)
            pthread_cond_wait(&cond, &lock);
        if (passes >= PASSES)
            break;
        passes++;
        token = (me + 1) % 4;
        pthread_cond_broadcast(&cond);
    }
    pthread_cond_broadcast(&cond);
    pthread_mutex_unlock(&lock);
    return NULL;
}

static void stress_futex(void)
{
    pthread_t t[4];
    token = passes = 0;
    for (long i = 0; i < 4; i++)
        REQUIRE(pthread_create(&t[i], NULL, passer, (void *)i) == 0);
    for (int i = 0; i < 4; i++)
        CHECK(pthread_join(t[i], NULL) == 0);
    CHECK(passes == PASSES);
}

int main(void)
{
    TEST_INIT("t_stress_threads");
    stress_create_join();
    stress_malloc();
    stress_futex();
    TEST_DONE();
}
