/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* What a signal handler is told about a synchronous fault: the fault address, whether the access was a read or
 * a write, si_code, trap number; and that a handler can change the saved registers and resume somewhere else
 * (the basis of structured exception handling on top of signals). */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include "test.h"

static sigjmp_buf jb;
static siginfo_t last;
static uint64_t g_err, g_trap, g_cr2, g_rip;
static void *resume_at;
static int mode; /* 0: leave through siglongjmp; 1: resume at resume_at with rax = 77 */
static volatile int count;

static void handler(int sig, siginfo_t *si, void *ctx)
{
    ucontext_t *uc = ctx;
    last = *si;
    g_err = uc->uc_mcontext.gregs[REG_ERR];
    g_trap = uc->uc_mcontext.gregs[REG_TRAPNO];
    g_cr2 = uc->uc_mcontext.gregs[REG_CR2];
    g_rip = uc->uc_mcontext.gregs[REG_RIP];
    count++;
    if (mode == 1) {
        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)resume_at;
        uc->uc_mcontext.gregs[REG_RAX] = 77;
        return;
    }
    if (sig == SIGTRAP)
        return; /* int3: simply carry on */
    siglongjmp(jb, 1);
}

static void install(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGSEGV, &sa, NULL) == 0);
    CHECK(sigaction(SIGFPE, &sa, NULL) == 0);
    CHECK(sigaction(SIGILL, &sa, NULL) == 0);
    CHECK(sigaction(SIGTRAP, &sa, NULL) == 0);
}

int main(void)
{
    TEST_INIT("t_sigfault");
    install();

    /* A read of an unmapped address: SEGV_MAPERR, the address, a read (err bit 1 clear), vector 14. */
    mode = 0;
    memset(&last, 0, sizeof last);
    if (sigsetjmp(jb, 1) == 0)
        *(volatile int *)0x1234;
    CHECK(last.si_signo == SIGSEGV && last.si_code == SEGV_MAPERR && (uintptr_t)last.si_addr == 0x1234);
    CHECK(g_trap == 14 && (g_err & 2) == 0 && g_cr2 == 0x1234);

    /* A write: the access shows in the error code. */
    memset(&last, 0, sizeof last);
    if (sigsetjmp(jb, 1) == 0)
        *(volatile int *)0x5678 = 1;
    CHECK(last.si_signo == SIGSEGV && (uintptr_t)last.si_addr == 0x5678 && (g_err & 2) != 0);

    /* A write to a read-only mapping: the page is there, access is refused: SEGV_ACCERR. */
    char *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(ro != MAP_FAILED);
    memset(&last, 0, sizeof last);
    if (sigsetjmp(jb, 1) == 0)
        *(volatile char *)(ro + 100) = 1;
    CHECK(last.si_code == SEGV_ACCERR && (uintptr_t)last.si_addr == (uintptr_t)(ro + 100) && (g_err & 2) != 0);

    /* Integer division by zero: SIGFPE / FPE_INTDIV, trap 0; the handler resumes after the instruction with rax = 77. */
    mode = 1;
    uint64_t r = 0;
    memset(&last, 0, sizeof last);
    __asm__ volatile(
        "lea 2f(%%rip), %%rax\n\t"
        "mov %%rax, %[res]\n\t"
        "xor %%edx, %%edx\n\t"
        "mov $1, %%eax\n\t"
        "xor %%ecx, %%ecx\n\t"
        "idiv %%ecx\n\t"
        "2:\n\t"
        "mov %%rax, %[r]\n\t"
        : [res] "=m"(resume_at), [r] "=m"(r)
        :
        : "rax", "rcx", "rdx", "memory");
    CHECK(last.si_signo == SIGFPE && last.si_code == FPE_INTDIV && g_trap == 0 && r == 77);

    /* An undefined instruction: SIGILL / ILL_ILLOPC, trap 6, resumed the same way. */
    memset(&last, 0, sizeof last);
    r = 0;
    __asm__ volatile(
        "lea 2f(%%rip), %%rax\n\t"
        "mov %%rax, %[res]\n\t"
        "ud2\n\t"
        "2:\n\t"
        "mov %%rax, %[r]\n\t"
        : [res] "=m"(resume_at), [r] "=m"(r)
        :
        : "rax", "memory");
    CHECK(last.si_signo == SIGILL && last.si_code == ILL_ILLOPC && g_trap == 6 && r == 77);

    /* int3: SIGTRAP, trap 3, rip just after the instruction; the program carries on. */
    mode = 0;
    count = 0;
    memset(&last, 0, sizeof last);
    __asm__ volatile("int3");
    CHECK(count == 1 && last.si_signo == SIGTRAP && g_trap == 3);

    /* Several faults in a row, one after the other (the signal is not left blocked: SA_NODEFER). */
    volatile int hits = 0;
    for (volatile int i = 0; i < 20; i++) {
        if (sigsetjmp(jb, 1) == 0)
            *(volatile int *)(uintptr_t)(0x10000 + (uintptr_t)i * 8);
        else
            hits++;
    }
    CHECK(hits == 20);

    TEST_DONE();
}
