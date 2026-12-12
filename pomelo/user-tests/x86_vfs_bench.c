// Freestanding benchmark for the VFS system calls that still take the big lock: stat (262) and open+close (257, 3), each
// phase run by N threads (N = CPUs from sched_getaffinity) for 2 s, then /proc/pomelo_bklprof dumped per phase.  Kernel built
// with --features bklprof.  gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie; run as init=/vfsbench.
typedef unsigned long u64; typedef long i64;
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d) {
    register i64 r10 __asm__("r10") = d; i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n, 0); }
static void num(i64 v) { char t[24], o[24]; int n = 0, k = 0; if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } while (n) o[k++] = t[--n]; o[k] = 0; out(o); }
static i64 now(void) { i64 ts[2]; sc(228, 1, (i64)ts, 0, 0); return ts[0] * 1000000000 + ts[1]; }
#define MAXT 16
static volatile int phase, stopf, ready, finished;
static volatile i64 ops[MAXT];
static char stk[MAXT][16384] __attribute__((aligned(16)));
#define NPH 10
static char snap[NPH][32768]; static int snapn[NPH];
static const char *const PHN[NPH] = {"stat", "open+close", "statx", "access", "open-wronly+close", "mmap+munmap", "mmap+touch+munmap", "mprotect", "brk", "thread create+exit+join"};
static char cstk[MAXT][8192] __attribute__((aligned(16)));
static volatile int ctid[MAXT];
static inline void op1(int ph, int id) {
    char st[256];
    if (ph == 1) sc(262, -100, (i64)"/init", (i64)st, 0);
    else if (ph == 3) { register i64 r10 __asm__("r10") = 0x7ff; register i64 r8 __asm__("r8") = (i64)st; i64 r; __asm__ volatile("syscall" : "=a"(r) : "a"(332), "D"(-100L), "S"("/init"), "d"(0L), "r"(r10), "r"(r8) : "rcx", "r11", "memory"); }
    else if (ph == 4) sc(21, (i64)"/init", 4, 0, 0);
    else if (ph == 6) { register i64 r10 __asm__("r10") = 0x22, r8 __asm__("r8") = -1, r9 __asm__("r9") = 0; i64 a; __asm__ volatile("syscall" : "=a"(a) : "a"(9), "D"(0L), "S"(65536L), "d"(3L), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory"); sc(11, a, 65536, 0, 0); }
    else if (ph == 7) { register i64 r10 __asm__("r10") = 0x22, r8 __asm__("r8") = -1, r9 __asm__("r9") = 0; i64 a; __asm__ volatile("syscall" : "=a"(a) : "a"(9), "D"(0L), "S"(65536L), "d"(3L), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory"); for (int o = 0; o < 65536; o += 4096) *(volatile char *)(a + o) = 1; sc(11, a, 65536, 0, 0); }
    else if (ph == 8) { static volatile i64 base[MAXT]; (void)base; sc(10, (i64)st & ~4095L, 4096, 3, 0); }
    else if (ph == 10) {
        ctid[id] = 1;
        i64 r; register i64 r10 __asm__("r10") = (i64)&ctid[id]; register i64 r8 __asm__("r8") = 0;
        __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n mov $60,%%eax\n xor %%edi,%%edi\n syscall\n 1:"
            : "=a"(r) : "a"(56), "D"(0x50f00L | 0x200000L | 0x1000000L), "S"(cstk[id] + 8192), "d"(0L), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
        if (r > 0) while (ctid[id]) sc(202, (i64)&ctid[id], 0, 1, 0);
    }
    else if (ph == 9) { i64 b = sc(12, 0, 0, 0, 0); sc(12, b + 4096, 0, 0, 0); sc(12, b, 0, 0, 0); }
    else { i64 fd = sc(257, -100, (i64)"/init", ph == 5 ? 1 : 0, 0); if (fd >= 0) sc(3, fd, 0, 0, 0); }
}
static void worker_body(int id) {
    char st[144];
    for (;;) {
        while (phase == 0) sc(24, 0, 0, 0, 0);
        int ph = phase; i64 n = 0;
        __sync_fetch_and_add(&ready, 1);
        while (!stopf) {
            for (int i = 0; i < 64; i++) {
                op1(ph, id);
            }
            n += 64;
        }
        ops[id] = n;
        __sync_fetch_and_add(&finished, 1);
        while (phase == ph) sc(24, 0, 0, 0, 0);
    }
}
void worker(void); 
static volatile int nextid;
void worker_c(void) { int id = __sync_fetch_and_add(&nextid, 1); worker_body(id); }
static int read_prof(char *b, int cap) {
    i64 fd = sc(257, -100, (i64)"/proc/pomelo_bklprof", 0, 0); if (fd < 0) return 0;
    int n = 0; i64 r; while (n < cap - 1 && (r = sc(0, fd, (i64)(b + n), cap - 1 - n, 0)) > 0) n += r;
    sc(3, fd, 0, 0, 0); b[n] = 0; return n;
}
void _start_c(void) {
    u64 mask[16] = {0}; int cpus = 0;
    if (sc(204, 0, sizeof mask, (i64)mask, 0) > 0) for (int i = 0; i < 16; i++) for (int b = 0; b < 64; b++) cpus += (mask[i] >> b) & 1;
    if (cpus < 1) cpus = 1; if (cpus > MAXT) cpus = MAXT;
    out("VFSBENCH threads "); num(cpus); out("\n");
    for (int k = 1; k < cpus; k++) {
        i64 ret; register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0;
        __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call worker_c\n hlt\n 1:"
            : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(stk[k] + 16384), "d"(0), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    }
    for (int ph = 1; ph <= NPH; ph++) {
        snapn[ph - 1] = 0;
        stopf = 0; ready = 0; finished = 0;
        phase = ph;
        // the main thread is worker 0
        snapn[0] = snapn[0];
        i64 t0 = now();
        __sync_fetch_and_add(&ready, 1);
        { int id = 0; i64 n = 0; char st[144];
          while (ready < cpus) sc(24, 0, 0, 0, 0);
          t0 = now();
          while (now() - t0 < 2000000000LL) {
              for (int i = 0; i < 64; i++) {
                  op1(ph, id);
              }
              n += 64;
          }
          stopf = 1; ops[id] = n; }
        i64 dt = now() - t0;
        while (finished < cpus - 1) sc(24, 0, 0, 0, 0);
        i64 tot = 0; for (int i = 0; i < cpus; i++) tot += ops[i];
        out("VFSBENCH "); out(PHN[ph - 1]); out(" ops/s "); num(tot * 1000000000LL / dt); out("\n");
        snapn[ph - 1] = read_prof(snap[ph - 1], sizeof snap[0]);
        phase = 0; stopf = 0; ready = 0;
        for (volatile int w = 0; w < 1000000; w++) ;
        // workers wait for phase != ph; they leave when phase changes
    }
    for (int p = 0; p < NPH; p++) { out("PROF after "); out(PHN[p]); out("\n"); sc(1, 1, (i64)snap[p], snapn[p], 0); }
    out("VFSBENCH DONE\n");
    sc(231, 0, 0, 0, 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
