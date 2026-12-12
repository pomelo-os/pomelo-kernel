// Correctness test for the lock-free statx and access/faccessat/faccessat2 (fast.rs 332, 21, 269, 439).  It prints one line per case; run it twice, once with the
// default kernel and once with `nofast` on the command line (every call then takes the normal path), and the two outputs must be equal
// (diff).  A rename race is checked inside the program.  gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie;
// run as init=/sxftest.
typedef unsigned long u64; typedef long i64;
static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f; i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d) { return sc6(n, a, b, c, d, 0, 0); }
static void out(const char *s) { u64 n = 0; while (s[n]) n++; sc(1, 1, (i64)s, n, 0); }
static void num(i64 v) { char t[24], o[24]; int n = 0, k = 0; if (v < 0) { out("-"); v = -v; } if (!v) t[n++] = '0'; while (v) { t[n++] = '0' + v % 10; v /= 10; } while (n) o[k++] = t[--n]; o[k] = 0; out(o); }
static int fails;
static void fail(const char *w) { out("SXFTEST FAIL: "); out(w); out("\n"); fails++; }
struct st { u64 dev, ino, nlink; unsigned mode, uid, gid, pad; u64 rdev; i64 size, blksize, blocks; u64 at[2], mt[2], ct[2], un[3]; };
static void show(const char *name, i64 r, struct st *s) {
    out(name); out(": "); num(r);
    if (r == 0) { out(" mode "); num(s->mode); out(" uid "); num(s->uid); out(" gid "); num(s->gid); out(" size "); num(s->size); out(" nlink "); num(s->nlink); out(" rdev "); num(s->rdev); }
    out("\n");
}
static i64 st4(const char *p, struct st *s) { (void)p; (void)s; return 0; }
static unsigned char xb[256];
static u64 rd(int o, int n) { u64 v = 0; for (int i = n - 1; i >= 0; i--) v = v << 8 | xb[o + i]; return v; }
static i64 stx(i64 d, const char *p, i64 fl) { for (int i = 0; i < 256; i++) xb[i] = 0xAA; return sc6(332, d, (i64)p, fl, 0x7ff, (i64)xb, 0); }
static void showx(const char *name, i64 r) {
    out(name); out(": "); num(r);
    if (r == 0) { out(" mask "); num(rd(0, 4)); out(" blksz "); num(rd(4, 4)); out(" nlink "); num(rd(16, 4)); out(" uid "); num(rd(20, 4)); out(" gid "); num(rd(24, 4)); out(" mode "); num(rd(28, 2));
        out(" ino "); num(rd(32, 8)); out(" size "); num(rd(40, 8)); out(" blocks "); num(rd(48, 8)); out(" rdev "); num(rd(128, 4)); out(","); num(rd(132, 4)); out(" dev "); num(rd(136, 4)); out(","); num(rd(140, 4));
        out(" btime "); num(rd(80, 8)); out(" pad "); num(rd(144, 8)); }
    out("\n");
}
static void both(const char *name, const char *p) {
    i64 r1 = stx(-100, p, 0); showx(name, r1);
    i64 r2 = stx(-100, p, 0x100); out("  nofollow "); num(r2); if (r2 == 0) { out(" mode "); num(rd(28, 2)); }
    i64 r3 = stx(-100, p, 0x6800); out(" synctype "); num(r3);
    out(" access");
    for (int m = 0; m < 8; m++) { out(" "); num(sc(21, (i64)p, m, 0, 0)); }
    out(" faccessat"); for (int m = 0; m < 8; m += 3) { out(" "); num(sc(269, -100, (i64)p, m, 0)); }
    out(" eaccess"); for (int m = 0; m < 8; m += 3) { out(" "); num(sc(439, -100, (i64)p, m, 0x200)); }
    out(" nofol"); num(sc(439, -100, (i64)p, 4, 0x100));
    out(" badmode"); num(sc(21, (i64)p, 8, 0, 0));
    out(" badflag"); num(sc(439, -100, (i64)p, 4, 0x4000));
    out("\n");
}
static volatile int stop, done;
static char stack[16384] __attribute__((aligned(16)));
void flipper(void) {
    while (!stop) { sc(82, (i64)"/r/a", (i64)"/r/b", 0, 0); sc(82, (i64)"/r/b", (i64)"/r/a", 0, 0); }
    __sync_fetch_and_add(&done, 1);
    for (;;) sc(60, 0, 0, 0, 0);
}
static void mkfile(const char *p, const char *data, int n, int mode) { i64 fd = sc(85, (i64)p, mode, 0, 0); if (fd >= 0) { sc(1, fd, (i64)data, n, 0); sc(3, fd, 0, 0, 0); } }
void _start_c(void) {
    struct st s; i64 r;
    sc(83, (i64)"/t", 0755, 0, 0); sc(83, (i64)"/t/d", 0755, 0, 0); sc(83, (i64)"/t/d/e", 0755, 0, 0);
    mkfile("/t/f", "hello", 5, 0644); mkfile("/t/d/g", "0123456789", 10, 0600); mkfile("/t/z", "", 0, 0000);
    sc(88, (i64)"/t/f", (i64)"/t/lnk", 0, 0); sc(88, (i64)"/t/d", (i64)"/t/dl", 0, 0); sc(88, (i64)"/t/nowhere", (i64)"/t/dang", 0, 0);
    sc(88, (i64)"/t/l2", (i64)"/t/l1", 0, 0); sc(88, (i64)"/t/l1", (i64)"/t/l2", 0, 0);
    sc(88, (i64)"/proc/self", (i64)"/t/toproc", 0, 0); sc(88, (i64)"/t", (i64)"/t/up", 0, 0);
    sc(83, (i64)"/t/nx", 0000, 0, 0); mkfile("/t/nx/secret", "x", 1, 0644);
    sc(83, (i64)"/r", 0755, 0, 0); mkfile("/r/a", "abcde", 5, 0644);
    both("root", "/"); both("dir", "/t"); both("dir slash", "/t/"); both("file", "/t/f"); both("file slash", "/t/f/"); both("nested", "/t/d/g");
    both("symlink", "/t/lnk"); both("symlink dir", "/t/dl/g"); both("dangling", "/t/dang"); both("loop", "/t/l1"); both("up", "/t/up/f");
    both("dotdot", "/t/d/../f"); both("dot", "/t/./f"); both("doubleslash", "//t//f"); both("missing", "/t/nope"); both("missing dir", "/nope/x");
    both("file as dir", "/t/f/x"); both("devnull", "/dev/null"); both("proc", "/proc/self"); both("proc root", "/proc"); both("sys", "/sys");
    both("to proc link", "/t/toproc"); both("empty", ""); both("unreadable", "/t/z"); both("noexec dir", "/t/nx/secret");
    { char longname[300]; for (int i = 0; i < 299; i++) longname[i] = 'a'; longname[299] = 0; both("long", longname); char lp[4200]; lp[0] = '/'; for (int i = 1; i < 4150; i++) lp[i] = 'b'; lp[4150] = 0; both("pathlong", lp); }
    // relative paths and dirfd
    sc(80, (i64)"/t/d", 0, 0, 0);
    both("rel file", "g"); both("rel dir", "e"); both("rel dotdot", "../f"); both("rel dot", ".");
    { i64 fd = sc(2, (i64)"/t", 0, 0, 0); r = stx(fd, "f", 0); showx("dirfd rel", r); r = stx(fd, "/t/f", 0); showx("dirfd abs", r); r = stx(fd, "", 0x1000); showx("empty path", r); r = stx(-100, "/t/f", 0x80000); showx("bad flag", r); r = stx(fd, "d/g", 0x100); showx("dirfd nofollow", r); r = stx(77, "f", 0); showx("bad dirfd", r);
      out("access dirfd rel "); num(sc(269, fd, (i64)"f", 4, 0)); out(" abs "); num(sc(269, fd, (i64)"/t/f", 4, 0)); out(" bad "); num(sc(269, 77, (i64)"f", 4, 0)); out("\n"); sc(3, fd, 0, 0, 0); }
    r = stx(-100, (const char *)8, 0); showx("path EFAULT", r);
    r = sc6(332, -100, (i64)"/t/f", 0, 0x7ff, 8, 0); out("buf EFAULT: "); num(r); out("\n");
    r = stx(-100, (const char *)0, 0); showx("null path", r); out("access EFAULT "); num(sc(21, 8, 4, 0, 0)); out("\n");
    // path string at the end of a mapped page, next page unmapped / mapped
    { i64 m = sc6(9, 0, 8192, 3, 0x22, -1, 0); char *e = (char *)m + 4096 - 6; const char *src = "/t/f"; for (int i = 0; i < 5; i++) e[i] = src[i]; e[4] = 0;
      r = stx(-100, e, 0); showx("page end mapped", r);
      e = (char *)m + 4096 - 4; e[0] = '/'; e[1] = 't'; e[2] = '/'; e[3] = 'f';
      sc(11, m + 4096, 4096, 0, 0);
      r = stx(-100, e, 0); showx("page end unmapped", r);
      sc(11, m, 4096, 0, 0); }
    // non-root user
    sc(80, (i64)"/", 0, 0, 0); sc(90, (i64)"/t/d", 0700, 0, 0);
    if (sc(117, 1000, 0, 0, 0) == 0) { both("ruid1000 euid0 ok", "/t/f"); both("ruid1000 euid0 dir", "/t/d/g"); both("ruid1000 euid0 z", "/t/z"); r = sc(117, 0, 0, 0, 0); out("setresuid back: "); num(r); out("\n"); }
    if (sc(117, 1000, 1000, 0, 0) == 0) { both("user ok", "/t/f"); both("user denied dir", "/t/d/g"); both("user nx", "/t/nx/secret"); both("user z", "/t/z"); r = sc(117, 0, 0, 0, 0); out("setuid back: "); num(r); out("\n"); }
    else { out("setuid: skipped\n"); }
    // rename race: a stat of /r/a is 0 (size 5) or ENOENT, nothing else
    { i64 ret; register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0; char *top = stack + sizeof stack;
      __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call flipper\n hlt\n 1:" : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(top), "d"(0), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
      int ok = 0, enoent = 0, other = 0;
      for (int i = 0; i < 300000; i++) { if (i & 1) { r = stx(-100, "/r/a", 0); if (r == 0 && rd(40, 8) == 5) ok++; else if (r == -2) enoent++; else other++; } else { r = sc(21, (i64)"/r/a", 4, 0, 0); if (r == 0) ok++; else if (r == -2) enoent++; else other++; } }
      stop = 1; while (!done) sc(24, 0, 0, 0, 0);
      if (other) fail("rename race: unexpected result"); if (!ok) fail("rename race: never saw the file");
      out("race ok/enoent/other: "); out(ok > 0 ? "some" : "none"); out(" "); num(other); out("\n"); }
    // chroot
    sc(161, (i64)"/t", 0, 0, 0); sc(80, (i64)"/", 0, 0, 0);
    both("chroot root", "/"); both("chroot file", "/f"); both("chroot proc", "/proc"); both("chroot up", "/../f");
    out(fails ? "SXFTEST FAILED\n" : "SXFTEST OK\n");
    sc(231, fails != 0, 0, 0, 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
