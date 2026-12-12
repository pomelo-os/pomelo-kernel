// Correctness test for the lock-free stat/lstat/newfstatat (fast.rs 4, 6, 262).  It prints one line per case; run it twice, once with the
// default kernel and once with `nofast` on the command line (every call then takes the normal path), and the two outputs must be equal
// (diff).  A rename race is checked inside the program.  gcc -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pic -no-pie;
// run as init=/statftest.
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
static void fail(const char *w) { out("STATFTEST FAIL: "); out(w); out("\n"); fails++; }
struct st { u64 dev, ino, nlink; unsigned mode, uid, gid, pad; u64 rdev; i64 size, blksize, blocks; u64 at[2], mt[2], ct[2], un[3]; };
static void show(const char *name, i64 r, struct st *s) {
    out(name); out(": "); num(r);
    if (r == 0) { out(" mode "); num(s->mode); out(" uid "); num(s->uid); out(" gid "); num(s->gid); out(" size "); num(s->size); out(" nlink "); num(s->nlink); out(" rdev "); num(s->rdev); }
    out("\n");
}
static i64 st4(const char *p, struct st *s) { return sc(4, (i64)p, (i64)s, 0, 0); }
static i64 st6(const char *p, struct st *s) { return sc(6, (i64)p, (i64)s, 0, 0); }
static i64 st262(i64 d, const char *p, struct st *s, i64 fl) { return sc(262, d, (i64)p, (i64)s, fl); }
static void both(const char *name, const char *p) {
    struct st a, b; i64 r1 = st4(p, &a), r2 = st6(p, &b), r3 = st262(-100, p, &a, 0), r4 = st262(-100, p, &b, 0x100);
    show(name, r1, &a);
    out("  lstat "); num(r2); out(" fstatat "); num(r3); out(" nofollow "); num(r4);
    if (r2 == 0) { out(" mode "); num(b.mode); out(" size "); num(b.size); }
    if (r4 == 0) { out(" nfmode "); num(b.mode); }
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
    { i64 fd = sc(2, (i64)"/t", 0, 0, 0); r = st262(fd, "f", &s, 0); show("dirfd rel", r, &s); r = st262(fd, "/t/f", &s, 0); show("dirfd abs", r, &s); r = st262(fd, "", &s, 0x1000); show("empty path", r, &s); r = st262(-100, "/t/f", &s, 0x800); show("bad flag", r, &s); r = st262(fd, "d/g", &s, 0x100); show("dirfd nofollow", r, &s); r = st262(77, "f", &s, 0); show("bad dirfd", r, &s); sc(3, fd, 0, 0, 0); }
    // bad pointers
    r = sc(4, 8, (i64)&s, 0, 0); show("path EFAULT", r, &s);
    r = sc(4, (i64)"/t/f", 8, 0, 0); out("buf EFAULT: "); num(r); out("\n");
    r = sc(4, 0, (i64)&s, 0, 0); show("null path", r, &s);
    // path string at the end of a mapped page, next page unmapped / mapped
    { i64 m = sc6(9, 0, 8192, 3, 0x22, -1, 0); char *e = (char *)m + 4096 - 6; const char *src = "/t/f"; for (int i = 0; i < 5; i++) e[i] = src[i]; e[4] = 0;
      r = st4(e, &s); show("page end mapped", r, &s);
      e = (char *)m + 4096 - 4; e[0] = '/'; e[1] = 't'; e[2] = '/'; e[3] = 'f';
      sc(11, m + 4096, 4096, 0, 0);
      r = st4(e, &s); show("page end unmapped", r, &s);
      sc(11, m, 4096, 0, 0); }
    // non-root user
    sc(80, (i64)"/", 0, 0, 0); sc(90, (i64)"/t/d", 0700, 0, 0);
    if (sc(117, 1000, 1000, 0, 0) == 0) { both("user ok", "/t/f"); both("user denied dir", "/t/d/g"); both("user nx", "/t/nx/secret"); r = sc(117, 0, 0, 0, 0); out("setuid back: "); num(r); out("\n"); }
    else { out("setuid: skipped\n"); }
    // rename race: a stat of /r/a is 0 (size 5) or ENOENT, nothing else
    { i64 ret; register i64 r10 __asm__("r10") = 0, r8 __asm__("r8") = 0; char *top = stack + sizeof stack;
      __asm__ volatile("syscall\n test %%rax,%%rax\n jnz 1f\n and $-16,%%rsp\n call flipper\n hlt\n 1:" : "=a"(ret) : "a"(56), "D"(0x50f00), "S"(top), "d"(0), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
      int ok = 0, enoent = 0, other = 0;
      for (int i = 0; i < 300000; i++) { r = st4("/r/a", &s); if (r == 0 && s.size == 5) ok++; else if (r == -2) enoent++; else other++; }
      stop = 1; while (!done) sc(24, 0, 0, 0, 0);
      if (other) fail("rename race: unexpected result"); if (!ok) fail("rename race: never saw the file");
      out("race ok/enoent/other: "); out(ok > 0 ? "some" : "none"); out(" "); num(other); out("\n"); }
    // chroot
    sc(161, (i64)"/t", 0, 0, 0); sc(80, (i64)"/", 0, 0, 0);
    both("chroot root", "/"); both("chroot file", "/f"); both("chroot proc", "/proc"); both("chroot up", "/../f");
    out(fails ? "STATFTEST FAILED\n" : "STATFTEST OK\n");
    sc(231, fails != 0, 0, 0, 0);
}
__asm__(".global _start\n_start:\n and $-16,%rsp\n call _start_c\n");
