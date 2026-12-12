// Correctness test for the lock-free mmap/munmap/mprotect/madvise/brk on anonymous memory (fast.rs 9, 10, 11, 12, 28).  One line per case;
// run with the default kernel and with `nofast=1` and compare (the addresses are chosen by the same allocator, so they must be equal), then
// a multi-thread stress: 4 threads map, touch, protect, discard and unmap private regions while the main thread forks and grows the heap.
// gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie; run as init=/mmftest.
typedef unsigned long u64; typedef long i64;
static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f; i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d) { return sc6(n, a, b, c, d, 0, 0); }
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n, 0); }
static void hex(u64 v) { char o[20]; int k = 0; out("0x"); char t[20]; int n = 0; if (!v) t[n++] = '0'; while (v) { t[n++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (n) o[k++] = t[--n]; o[k] = 0; out(o); }
static void num(i64 v) { char t[24], o[24]; int n = 0, k = 0; if (v < 0) { out("-"); v = -v; } if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } while (n) o[k++] = t[--n]; o[k] = 0; out(o); }
static int fails;
static void fail(const char *w) { out("MMFTEST FAIL: "); out(w); out("\n"); fails++; }
#define MMAP(a, l, p, f) sc6(9, (a), (l), (p), (f), -1, 0)
static int pfd[2];
// can the kernel read / write `len` bytes at addr?  (pipe write reads user memory, pipe read writes it)
static i64 kread(u64 addr) { return sc(1, pfd[1], addr, 1, 0); }
static i64 kwrite(u64 addr) { char c = 'x'; sc(1, pfd[1], (i64)&c, 1, 0); return sc(0, pfd[0], addr, 1, 0); }
static void drain(void) { char b[64]; sc(0, pfd[0], (i64)b, 64, 0); }
static u64 base;
static void res(const char *name, i64 r) { out(name); out(": "); if ((u64)r >= 0x700000000000UL && (u64)r < 0x800000000000UL && base) { out("base"); num((i64)((u64)r - base)); } else if (r > 4096 || r < -4096) hex(r); else num(r); out("\n"); }
static volatile int stop, done, bad;
static char stack[4][16384] __attribute__((aligned(16)));
static void spawn(char *top, void (*fn)(void)) {
    i64 ret; register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0; register void (*f)(void) __asm__("rbx") = fn;
    __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call *%%rbx\n hlt\n 1:" : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(top), "d"(0), "r"(r10), "r"(r8), "r"(f) : "rcx", "r11", "memory");
}
static void worker_body(int id) {
    for (int it = 0; it < 4000 && !stop; it++) {
        u64 len = 4096 * (1 + (it % 16));
        volatile unsigned char *p = (volatile unsigned char *)MMAP(0, len, 3, 0x22);
        if ((u64)p > (u64)-4096) { bad++; continue; }
        for (u64 o = 0; o < len; o += 4096) p[o] = (unsigned char)(id * 16 + o / 4096 + it);
        for (u64 o = 0; o < len; o += 4096) if (p[o] != (unsigned char)(id * 16 + o / 4096 + it)) bad++;
        if (sc(10, (i64)p, len, 1, 0) != 0) bad++;                       // read-only
        if (p[0] != (unsigned char)(id * 16 + it)) bad++;
        if (sc(10, (i64)p, len, 3, 0) != 0) bad++;
        if (len > 4096) { if (sc(11, (i64)p + 4096, 4096, 0, 0) != 0) bad++; }   // punch a hole in the middle or end
        if (sc(28, (i64)p, 4096, 4, 0) != 0) bad++;                      // DONTNEED the first page
        if (p[0] != 0) bad++;                                            // reads as zero again
        // unmap what is still ours: the hole at p+4096 may already belong to another thread
        if (sc(11, (i64)p, 4096, 0, 0) != 0) bad++;
        if (len > 8192) { if (sc(11, (i64)p + 8192, len - 8192, 0, 0) != 0) bad++; }
        if (len <= 8192 && len > 4096) { /* second page already unmapped */ }
    }
    __sync_fetch_and_add(&done, 1);
}
void w0(void) { worker_body(0); for (;;) sc(60, 0, 0, 0, 0); }
void w1(void) { worker_body(1); for (;;) sc(60, 0, 0, 0, 0); }
void w2(void) { worker_body(2); for (;;) sc(60, 0, 0, 0, 0); }
void w3(void) { worker_body(3); for (;;) sc(60, 0, 0, 0, 0); }

// widening mprotect without a TLB shoot-down: helpers read a read-only page (cache a read-only translation), main makes it writable, helpers must be able to write
static volatile u64 w_region; static volatile int w_gen, w_ready, w_acks, w_bad, w_stop;
static void helper_body(int id) {
    int seen = 0;
    while (!w_stop) {
        while (w_gen == seen && !w_stop) sc(24, 0, 0, 0, 0);
        if (w_stop) break;
        volatile unsigned char *p = (volatile unsigned char *)w_region;
        if (p[id] != 0) w_bad++;              // read: caches a read-only translation on this CPU
        seen = w_gen; __sync_fetch_and_add(&w_ready, 1);
        while (w_gen == seen && !w_stop) sc(24, 0, 0, 0, 0);   // main widens, then bumps the generation
        if (w_stop) break;
        p[id] = (unsigned char)(id + 1);      // write: the stale read-only entry takes a spurious fault, which must be repaired
        seen = w_gen; __sync_fetch_and_add(&w_acks, 1);
    }
    __sync_fetch_and_add(&done, 1);
}
void h1(void) { helper_body(1); for (;;) sc(60, 0, 0, 0, 0); }
void h2(void) { helper_body(2); for (;;) sc(60, 0, 0, 0, 0); }
void h3(void) { helper_body(3); for (;;) sc(60, 0, 0, 0, 0); }
static void widen_test(void) {
    done = 0; spawn(stack[1] + 16384, h1); spawn(stack[2] + 16384, h2); spawn(stack[3] + 16384, h3);
    int wbad = 0;
    for (int it = 0; it < 300; it++) {
        i64 r = MMAP(0, 4096, 1, 0x22);               // PROT_READ
        if ((u64)r > (u64)-4096) { wbad++; continue; }
        w_ready = 0; w_acks = 0; w_region = r; w_gen += 1;
        while (w_ready < 3) sc(24, 0, 0, 0, 0);
        if (sc(10, r, 4096, 3, 0) != 0) wbad++;      // widen: no IPI
        w_gen += 1;
        while (w_acks < 3) sc(24, 0, 0, 0, 0);
        volatile unsigned char *p = (volatile unsigned char *)r;
        if (p[1] != 2 || p[2] != 3 || p[3] != 4) wbad++;
        if (sc(11, r, 4096, 0, 0) != 0) wbad++;
    }
    w_stop = 1; while (done < 3) sc(24, 0, 0, 0, 0);
    out("widen test bad "); num(wbad + w_bad); out("\n"); if (wbad + w_bad) fail("widening mprotect");
}
void _start_c(void) {
    sc(293, (i64)pfd, 0x800, 0, 0);
    i64 a = MMAP(0, 8192, 3, 0x22); base = a; res("anon rw", a); res("anon rw again", MMAP(0, 4096, 3, 0x22)); res("noreserve stack", MMAP(0, 4096, 3, 0x22 | 0x4000 | 0x20000));
    res("prot none", MMAP(0, 4096, 0, 0x22)); res("len 0", MMAP(0, 0, 3, 0x22)); res("huge", MMAP(0, 1UL << 62, 3, 0x22)); res("wx", MMAP(0, 4096, 7, 0x22)); res("bad prot", MMAP(0, 4096, 0x10, 0x22));
    res("shared anon", MMAP(0, 4096, 3, 0x21)); res("fixed", MMAP(0x500000000UL, 4096, 3, 0x32)); res("fixed noreplace", MMAP(0x500000000UL, 4096, 3, 0x32 | 0x100000)); res("unaligned len", MMAP(0, 5000, 3, 0x22));
    res("populate", MMAP(0, 8192, 3, 0x22 | 0x8000)); res("neither private nor shared", MMAP(0, 4096, 3, 0x20));
    res("kread rw", kread(a)); drain(); res("kwrite rw", kwrite(a)); drain();
    res("mprotect ro", sc(10, a, 8192, 1, 0)); res("kread ro", kread(a)); drain(); res("kwrite ro", kwrite(a)); drain();
    res("mprotect none", sc(10, a, 4096, 0, 0)); res("kread none", kread(a)); drain(); res("kread second page", kread(a + 4096)); drain();
    res("mprotect rw", sc(10, a, 8192, 3, 0)); res("mprotect unaligned", sc(10, a + 1, 4096, 3, 0)); res("mprotect len 0", sc(10, a, 0, 3, 0)); res("mprotect unmapped", sc(10, 0x600000000UL, 4096, 3, 0)); res("mprotect wx", sc(10, a, 4096, 7, 0));
    res("mprotect past end", sc(10, a, 16384, 3, 0));
    *(volatile char *)a = 7; res("madvise dontneed", sc(28, a, 4096, 4, 0)); res("zero after", *(volatile char *)a); res("madvise free", sc(28, a, 4096, 8, 0)); res("madvise unaligned", sc(28, a + 1, 4096, 4, 0)); res("madvise bad advice", sc(28, a, 4096, 99, 0)); res("madvise unmapped", sc(28, 0x600000000UL, 4096, 4, 0)); res("madvise len 0", sc(28, a, 0, 4, 0));
    res("munmap unaligned", sc(11, a + 1, 4096, 0, 0)); res("munmap len 0", sc(11, a, 0, 0, 0)); res("munmap hole", sc(11, 0x600000000UL, 8192, 0, 0)); res("munmap middle", sc(11, a + 4096, 4096, 0, 0)); res("kread after unmap", kread(a + 4096)); drain(); res("munmap first", sc(11, a, 8192, 0, 0));
    res("munmap twice", sc(11, a, 8192, 0, 0));
    { i64 b = MMAP(0, 4096 * 6, 3, 0x22); sc(11, b + 4096 * 2, 4096, 0, 0); res("munmap spanning hole", sc(11, b, 4096 * 6, 0, 0)); }
    { i64 f = sc(2, (i64)"/init", 0, 0, 0); i64 m = sc6(9, 0, 4096, 1, 2, f, 0); res("file mapping", m > 0 ? 1 : m); res("mprotect file", sc(10, m, 4096, 1, 0)); res("munmap file", sc(11, m, 4096, 0, 0)); res("madvise file", sc(28, m, 4096, 4, 0)); sc(3, f, 0, 0, 0); }
    { i64 s = MMAP(0, 4096, 3, 0x21); res("munmap shared", sc(11, s, 4096, 0, 0)); }
    // brk
    { i64 b0 = sc(12, 0, 0, 0, 0); res("brk query nonzero", b0 != 0); res("brk grow", sc(12, b0 + 16384, 0, 0, 0) - b0); *(volatile char *)(b0 + 8192) = 1; res("brk shrink", sc(12, b0 + 4096, 0, 0, 0) - b0); res("brk below start", sc(12, 1, 0, 0, 0) == b0 + 4096); res("brk same", sc(12, b0 + 4096, 0, 0, 0) - b0); res("brk huge", sc(12, b0 + (1UL << 40), 0, 0, 0) == b0 + 4096); sc(12, b0, 0, 0, 0); }
    // limits
    { u64 lim[2]; sc(97, 9, (i64)lim, 0, 0); u64 save0 = lim[0], save1 = lim[1]; u64 nl[2] = {1UL << 30, save1}; res("setrlimit as", sc(160, 9, (i64)nl, 0, 0)); res("under limit", MMAP(0, 1 << 20, 3, 0x22) > 4096); res("over limit", MMAP(0, 1UL << 31, 3, 0x22)); res("brk over limit", sc(12, sc(12, 0, 0, 0, 0) + (1UL << 31), 0, 0, 0) < (1UL << 40)); lim[0] = save0; lim[1] = save1; sc(160, 9, (i64)lim, 0, 0); }
    // mlockall(MCL_FUTURE) makes new mappings locked: the fast path must decline
    res("mlockall future", sc(151, 2, 0, 0, 0)); res("mmap under mlockall", MMAP(0, 8192, 3, 0x22) > 4096); res("munlockall", sc(152, 0, 0, 0, 0)); res("mmap after munlockall", MMAP(0, 8192, 3, 0x22) > 4096);
    // stress
    spawn(stack[0] + 16384, w0); spawn(stack[1] + 16384, w1); spawn(stack[2] + 16384, w2); spawn(stack[3] + 16384, w3);
    { char *canary = (char *)MMAP(0, 4096, 3, 0x22); canary[0] = 42; int forks = 0, fbad = 0; i64 b0 = sc(12, 0, 0, 0, 0);
      while (done < 4 && forks < 300) {
          i64 pid = sc(57, 0, 0, 0, 0);
          if (pid == 0) { sc(231, canary[0] == 42 ? 0 : 9, 0, 0, 0); }
          if (pid > 0) { int st = 0; sc(61, pid, (i64)&st, 0, 0); if (st != 0) fbad++; forks++; }
          sc(12, b0 + 4096 * (forks % 8 + 1), 0, 0, 0); *(volatile char *)b0 = (char)forks;
      }
      while (done < 4) sc(24, 0, 0, 0, 0);
      out("stress forks "); out(forks >= 1 ? "some" : "none"); out(" fork-bad "); num(fbad); out(" worker-bad "); num(bad); out("\n");
      if (fbad) fail("fork saw a wrong canary"); if (bad) fail("worker mismatch"); if (!forks) fail("no forks"); }
    widen_test();
    out(fails ? "MMFTEST FAILED\n" : "MMFTEST OK\n");
    sc(231, fails != 0, 0, 0, 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
