/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* AVX / AVX-512 state: XCR0, and that the YMM/ZMM/opmask registers survive context switches (timer preemption and
 * sched_yield, more threads than CPUs), signals (the handler clobbers everything; the XSAVE image in the signal frame
 * is checked and a change made by the handler must take effect at sigreturn), and fork.  All register traffic happens
 * inside single asm blocks: libc's memcpy etc. use the vector registers themselves. */
#define _GNU_SOURCE
#include "test.h"
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <ucontext.h>
#include <sys/syscall.h>

#define BUFSZ 2112 /* 16 x 32 (ymm) at 0, 32 x 64 (zmm) at 0, 8 x 8 (k) at 2048 */
typedef struct { uint8_t b[BUFSZ] __attribute__((aligned(64))); } regs_t;

static int have_avx, have_avx512;
static uint64_t xcr0;

#define Y16(M)  M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)
#define Z32(M)  M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15) M(16) M(17) M(18) M(19) M(20) M(21) M(22) M(23) M(24) M(25) M(26) M(27) M(28) M(29) M(30) M(31)
#define K8(M)  M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7)
#define LDY(n) "vmovdqu " #n "*32(%[in]), %%ymm" #n "\n"
#define STY(n) "vmovdqu %%ymm" #n ", " #n "*32(%[out])\n"
#define LDZ(n) "vmovdqu64 " #n "*64(%[in]), %%zmm" #n "\n"
#define STZ(n) "vmovdqu64 %%zmm" #n ", " #n "*64(%[out])\n"
#define LDK(n) "kmovq 2048+" #n "*8(%[in]), %%k" #n "\n"
#define STK(n) "kmovq %%k" #n ", 2048+" #n "*8(%[out])\n"

/* Spin (dec loop), then `yields` sched_yield calls (raw syscall), then spin again, all inside the asm block. */
#define SPIN_YIELD \
    "mov %[spin], %%rcx\n" \
    "1: dec %%rcx\n jnz 1b\n" \
    "mov %[yields], %%r8\n" \
    "2: test %%r8, %%r8\n jz 3f\n" \
    "mov $24, %%eax\n syscall\n dec %%r8\n jmp 2b\n" \
    "3: mov %[spin], %%rcx\n" \
    "4: dec %%rcx\n jnz 4b\n"

#define CLOBBERS "memory", "rax", "rcx", "rdx", "r8", "r11", \
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"

static void run_ymm(const regs_t *in, regs_t *out, unsigned long spin, unsigned long yields)
{
    __asm__ volatile(Y16(LDY) SPIN_YIELD Y16(STY)
                     : : [in] "r"(in), [out] "r"(out), [spin] "r"(spin), [yields] "r"(yields) : CLOBBERS);
}

static void run_zmm(const regs_t *in, regs_t *out, unsigned long spin, unsigned long yields)
{
    __asm__ volatile(Z32(LDZ) K8(LDK) SPIN_YIELD Z32(STZ) K8(STK)
                     : : [in] "r"(in), [out] "r"(out), [spin] "r"(spin), [yields] "r"(yields)
                     : CLOBBERS);
}

static void fill(regs_t *r, unsigned seed)
{
    for (unsigned i = 0; i < BUFSZ; i++)
        r->b[i] = (uint8_t)(seed * 131u + i * 7u + (i >> 5) * 13u + 1);
}

static uint64_t xgetbv0(void)
{
    uint32_t lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return (uint64_t)hi << 32 | lo;
}

static void cpuid(uint32_t leaf, uint32_t sub, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "0"(leaf), "2"(sub));
}

/* ---- threads: every thread keeps its own pattern in the registers while the others run ---- */
struct targ { int id; int zmm; unsigned long spin, yields; int rounds; int bad; };

static void *worker(void *p)
{
    struct targ *t = p;
    static __thread regs_t in, out;
    for (int r = 0; r < t->rounds; r++) {
        fill(&in, t->id * 1000 + r);
        memset(&out, 0, sizeof out);
        if (t->zmm) {
            run_zmm(&in, &out, t->spin, t->yields);
            if (memcmp(in.b, out.b, BUFSZ)) { t->bad++; break; }
        } else {
            run_ymm(&in, &out, t->spin, t->yields);
            if (memcmp(in.b, out.b, 512)) { t->bad++; break; }
        }
    }
    return NULL;
}

static void threads_test(int zmm)
{
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int n = ncpu * 2 > 4 ? ncpu * 2 : 4;
    if (n > 16) n = 16;
    pthread_t th[16];
    struct targ a[16];
    for (int i = 0; i < n; i++) {
        a[i] = (struct targ){ .id = i + 1, .zmm = zmm, .spin = (i & 1) ? 3000000 : 40000000, .yields = (i & 1) ? 20 : 0,
                              .rounds = (i & 1) ? 60 : 8, .bad = 0 };
        REQUIRE(pthread_create(&th[i], NULL, worker, &a[i]) == 0);
    }
    int bad = 0;
    for (int i = 0; i < n; i++) {
        pthread_join(th[i], NULL);
        bad += a[i].bad;
    }
    CHECK(bad == 0);
    printf("t_avx: %d threads on %d cpu(s), %s state preserved across switches: %s\n", n, ncpu, zmm ? "zmm/k" : "ymm", bad ? "NO" : "yes");
}

/* ---- signals ---- */
static volatile int sig_ok, sig_seen;
static unsigned ymm_hi_off;

static void handler(int sig, siginfo_t *si, void *ucv)
{
    (void)sig; (void)si;
    ucontext_t *uc = ucv;
    /* Trash every vector register first: the interrupted program's values must come back from the frame. */
    static regs_t junk;
    memset(&junk, 0xee, sizeof junk);
    if (have_avx512) { regs_t *j = &junk; __asm__ volatile(Z32(LDZ) K8(LDK) : : [in] "r"(j) : CLOBBERS); }
    else { regs_t *j = &junk; __asm__ volatile(Y16(LDY) : : [in] "r"(j) : CLOBBERS); }
    uint8_t *fp = (uint8_t *)uc->uc_mcontext.fpregs;
    uint32_t magic1, xsz, ext;
    uint64_t xf;
    memcpy(&magic1, fp + 464, 4);
    memcpy(&ext, fp + 468, 4);
    memcpy(&xf, fp + 472, 8);
    memcpy(&xsz, fp + 480, 4);
    int ok = 1;
    ok &= (((uintptr_t)fp & 63) == 0);
    ok &= (magic1 == 0x46505853);
    ok &= (ext == xsz + 4);
    uint32_t magic2 = 0;
    memcpy(&magic2, fp + xsz, 4);
    ok &= (magic2 == 0x46505845);
    ok &= (xf == xcr0);
    ok &= (uc->uc_flags & 1) != 0; /* UC_FP_XSTATE */
    if (have_avx) {
        /* The YMM_Hi128 component: 16 x 16 bytes at the offset CPUID leaf 0xD sub 2 reports.  Test pattern: ymm5 high half. */
        ok &= (ymm_hi_off >= 576);
        regs_t ref;
        fill(&ref, 77);
        ok &= !memcmp(fp + ymm_hi_off + 5 * 16, ref.b + 5 * 32 + 16, 16);
        ok &= !memcmp(fp + 160 + 5 * 16, ref.b + 5 * 32, 16); /* xmm5 in the legacy area */
        /* The handler changes ymm5's high half; sigreturn must load it. */
        memset(fp + ymm_hi_off + 5 * 16, 0x5a, 16);
        uint64_t bv; memcpy(&bv, fp + 512, 8);
        bv |= 4;
        memcpy(fp + 512, &bv, 8);
    }
    sig_ok = ok;
    sig_seen = 1;
}

static void signal_test(void)
{
    struct sigaction sa = { .sa_sigaction = handler, .sa_flags = SA_SIGINFO };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);
    uint32_t a, b, c, d;
    cpuid(0xd, 2, &a, &b, &c, &d);
    ymm_hi_off = b;
    static regs_t in, out;
    fill(&in, 77);
    long pid = getpid();
    sig_seen = 0;
    /* load; tgkill(self, SIGUSR1) via raw syscall; store.  The signal arrives at the syscall's return. */
    __asm__ volatile(Y16(LDY)
                     "mov $234, %%eax\n mov %[pid], %%rdi\n mov %[pid], %%rsi\n mov $10, %%edx\n syscall\n"
                     Y16(STY)
                     : : [in] "r"(&in), [out] "r"(&out), [pid] "r"(pid) : CLOBBERS, "rdi", "rsi");
    CHECK(sig_seen == 1);
    CHECK(sig_ok == 1);
    if (have_avx) {
        /* ymm5 high half now carries the handler's value, everything else is as before. */
        regs_t exp = in;
        memset(exp.b + 5 * 32 + 16, 0x5a, 16);
        CHECK(!memcmp(exp.b, out.b, 512));
    }
    printf("t_avx: signal frame (xstate magic, size, features) and state round trip: %s\n", sig_seen && sig_ok ? "ok" : "BAD");
}

/* ---- fork: parent and child keep different values ---- */
static void fork_test(void)
{
    static regs_t in, out, in2, out2;
    fill(&in, 5);
    fill(&in2, 6);
    long r;
    /* fork inside the asm block; the child stores its registers before any C code can touch them */
    __asm__ volatile(Y16(LDY)
                     "mov $57, %%eax\n syscall\n test %%rax, %%rax\n jnz 5f\n"
                     Y16(STY)
                     "5: mov %%rax, %[r]\n"
                     : [r] "=m"(r) : [in] "r"(&in), [out] "r"(&out) : CLOBBERS);
    if (r == 0) {
        /* child: registers equal the parent's at fork; then take our own values and spin so that the parent runs too */
        int bad = memcmp(in.b, out.b, 512) != 0;
        run_ymm(&in2, &out2, 20000000, 10);
        bad |= memcmp(in2.b, out2.b, 512) != 0;
        _exit(bad ? 3 : 0);
    }
    /* parent: its registers must be untouched by the child's activity */
    regs_t *o = &out;
    run_ymm(&in, o, 30000000, 10);
    CHECK(!memcmp(in.b, out.b, 512));
    int st = 0;
    waitpid((pid_t)r, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("t_avx: fork keeps and separates ymm state: %s\n", (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? "ok" : "BAD");
}

int main(void)
{
    TEST_INIT("t_avx");
    uint32_t a, b, c, d;
    cpuid(1, 0, &a, &b, &c, &d);
    int osxsave = (c >> 27) & 1, avx_cpuid = (c >> 28) & 1;
    cpuid(7, 0, &a, &b, &c, &d);
    int avx512f = (b >> 16) & 1;
    if (osxsave) xcr0 = xgetbv0();
    printf("t_avx: cpuid avx=%d avx512f=%d osxsave=%d xcr0=%#llx\n", avx_cpuid, avx512f, osxsave, (unsigned long long)xcr0);
#ifdef __linux__
    /* The kernel must not advertise what it cannot save: AVX in CPUID with OSXSAVE=0 or XCR0 lacking the bits is allowed
     * (user space then does not use it), but OSXSAVE=1 must come with SSE + x87 in XCR0. */
    if (osxsave) CHECK((xcr0 & 3) == 3);
#endif
    have_avx = osxsave && avx_cpuid && (xcr0 & 6) == 6;
    have_avx512 = have_avx && avx512f && (xcr0 & 0xe0) == 0xe0;
    if (!have_avx) {
        printf("t_avx: no AVX with OS support here: skipped (%s)\n", avx_cpuid ? "CPU has AVX but the OS does not enable it" : "CPU has no AVX");
        printf("t_avx: %s\n", t_failures ? "FAILED" : "ok");
        return t_failures ? 1 : 0;
    }
    threads_test(0);
    signal_test();
    fork_test();
    if (have_avx512) {
        threads_test(1);
    } else {
        printf("t_avx: no AVX-512 state enabled: zmm part skipped\n");
    }
    printf("t_avx: %s\n", t_failures ? "FAILED" : "ok");
    return t_failures ? 1 : 0;
}
