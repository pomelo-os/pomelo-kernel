// SPDX-License-Identifier: GPL-2.0
/* Cooperative coroutines and the main loop of the emulated kernel.  Only blocking calls switch
 * coroutines, so spinlock-protected sections of the (uniprocessor) Linux code are never torn. */
#define _GNU_SOURCE
#include "hl.h"
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define STACK_SIZE (256 * 1024)

struct hl_co {
	ucontext_t ctx;
	void (*fn)(void *);
	void *arg, *user;
	void *stack;
	int state; /* 0 runnable, 1 running, 2 blocked, 3 dead */
	int queued;
	struct hl_co *next;
};

static ucontext_t sched_ctx;
static hl_co *cur;
static hl_co *runq_head, *runq_tail;
static hl_co *free_stacks; /* dead coroutines whose stack is reused */
static size_t live;
int hl_stop;

static void runq_push(hl_co *c)
{
	if (c->queued) return;
	c->queued = 1; c->next = NULL;
	if (runq_tail) runq_tail->next = c; else runq_head = c;
	runq_tail = c;
}

static hl_co *runq_pop(void)
{
	hl_co *c = runq_head;
	if (!c) return NULL;
	runq_head = c->next;
	if (!runq_head) runq_tail = NULL;
	c->queued = 0;
	return c;
}

static void trampoline(unsigned lo, unsigned hi)
{
	hl_co *c = (hl_co *)(((uintptr_t)hi << 32) | lo);
	c->fn(c->arg);
	c->state = 3;
	swapcontext(&c->ctx, &sched_ctx);
}

hl_co *hl_co_spawn(void (*fn)(void *), void *arg, void *user)
{
	hl_co *c = free_stacks;
	if (c) {
		free_stacks = c->next;
	} else {
		c = calloc(1, sizeof *c);
		c->stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (c->stack == MAP_FAILED) { free(c); return NULL; }
	}
	c->fn = fn; c->arg = arg; c->user = user; c->state = 0; c->queued = 0; c->next = NULL;
	getcontext(&c->ctx);
	c->ctx.uc_stack.ss_sp = c->stack;
	c->ctx.uc_stack.ss_size = STACK_SIZE;
	c->ctx.uc_link = NULL;
	makecontext(&c->ctx, (void (*)(void))trampoline, 2, (unsigned)(uintptr_t)c, (unsigned)((uintptr_t)c >> 32));
	live++;
	runq_push(c);
	return c;
}

hl_co *hl_co_self(void) { return cur; }
void *hl_co_user(hl_co *c) { return c ? c->user : NULL; }
size_t hl_co_count(void) { return live; }

void hl_co_block(void)
{
	if (!cur) hl_abort("blocking in scheduler context (a timer/tasklet/softirq tried to sleep)");
	cur->state = 2;
	swapcontext(&cur->ctx, &sched_ctx);
}

void hl_co_wake(hl_co *c)
{
	if (c->state == 2 || c->state == 1) {
		/* a wake-up before the sleeper reached hl_co_block is remembered by the queue entry */
		if (c->state == 2) c->state = 0;
		runq_push(c);
	}
}

void hl_co_yield(void)
{
	if (!cur) return;
	cur->state = 0;
	runq_push(cur);
	swapcontext(&cur->ctx, &sched_ctx);
}

/* Run every runnable coroutine until the queue is empty. */
static int run_coroutines(void)
{
	int ran = 0;
	hl_co *c;
	while ((c = runq_pop())) {
		if (c->state == 3) continue;
		c->state = 1;
		cur = c;
		ksvc_set_current(c->user);
		swapcontext(&sched_ctx, &c->ctx);
		cur = NULL;
		ksvc_set_current(NULL);
		ran = 1;
		if (c->state == 3) {
			live--;
			c->next = free_stacks;
			free_stacks = c;
		}
	}
	return ran;
}

extern void hl_status_tick(void);
extern volatile unsigned long hl_loop_ticks;
extern int hl_last_timeout;
void hl_loop_run(void)
{
	while (!hl_stop) {
		hl_status_tick();
		hl_loop_ticks++;
		int progress = 0;
		for (int i = 0; i < 64; i++) {
			int a = run_coroutines();
			ksvc_softirqs(hl_mono_ns());
			if (!a && !runq_head) break;
			progress = 1;
		}
		if (runq_head) { hl_np_poll_io(0); continue; }
		uint64_t dl = ksvc_next_deadline_ns(), now = hl_mono_ns();
		int timeout = 1000;
		if (dl) {
			uint64_t ms = dl <= now ? 0 : (dl - now + 999999) / 1000000; /* 64-bit: far deadlines must not wrap to a negative (infinite) poll timeout */
			timeout = ms > 1000 ? 1000 : (int)ms;
		}
		hl_last_timeout = timeout;
		hl_np_poll_io(timeout);
		(void)progress;
	}
}
