// Regression test for THP-lite / madvise / move_pages (static, no libc extras): gcc -O2 -static -o thp_madvise_test thp_madvise_test.c
// Runs on Linux (reference behaviour) and on Pomelo. Exit 0 = all passed. Prints PASS/FAIL lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <stdint.h>
#include <fcntl.h>
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif
static int fails;
#define CHECK(c, what) do { int ok_ = !!(c); printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)
#define M2 (2UL << 20)
static long minflt(void) { struct rusage r; getrusage(RUSAGE_SELF, &r); return r.ru_minflt; }
int main(void) {
  size_t len = 16 * M2;
  uint8_t *raw = mmap(0, len + M2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint8_t *a = (uint8_t *)(((uintptr_t)raw + M2 - 1) & ~(M2 - 1));
  CHECK(raw != MAP_FAILED, "mmap anon");
  CHECK(madvise(a, 8 * M2, MADV_HUGEPAGE) == 0, "madvise(MADV_HUGEPAGE)");
  CHECK(madvise(a + 8 * M2, 8 * M2, MADV_NOHUGEPAGE) == 0, "madvise(MADV_NOHUGEPAGE)");
  long f0 = minflt();
  for (size_t i = 0; i < 8 * M2; i += 4096) a[i] = (uint8_t)(i >> 12);
  long fh = minflt() - f0; f0 = minflt();
  for (size_t i = 8 * M2; i < 16 * M2; i += 4096) a[i] = 1;
  long fn = minflt() - f0;
  printf("INFO faults: hugepage-advised 16 MiB=%ld (4 KiB pages: %d)  nohugepage 16 MiB=%ld\n", fh, 8 * 512, fn);
  CHECK(fn >= 8 * 512 - 8, "NOHUGEPAGE region faults once per 4 KiB page");
  CHECK(fh <= 8 * 512 / 16, "HUGEPAGE region takes at least 16x fewer faults (Pomelo: 8 batched faults; Linux THP: 8)");
  int ok = 1; for (size_t i = 0; i < 8 * M2; i += 4096) if (a[i] != (uint8_t)(i >> 12)) ok = 0;
  CHECK(ok, "contents intact after batched fault");
  // fork + COW: child writes, parent must not see it
  pid_t c = fork();
  if (c == 0) { for (size_t i = 0; i < 8 * M2; i += 4096) a[i] = 0xEE; _exit(a[M2 + 4096] == 0xEE ? 0 : 1); }
  int st; waitpid(c, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child sees its own writes");
  ok = 1; for (size_t i = 0; i < 8 * M2; i += 4096) if (a[i] != (uint8_t)(i >> 12)) ok = 0;
  CHECK(ok, "parent unaffected by child COW writes");
  // child gets a private copy on parent write too
  // munmap a hole in the middle of a hugepage block, then mprotect part
  CHECK(munmap(a + M2 + 4096 * 3, 4096) == 0, "munmap one 4 KiB page inside a huge block");
  CHECK(mprotect(a + 2 * M2, 4096 * 5, PROT_READ) == 0, "mprotect part of a huge block");
  CHECK(a[2 * M2 + 4096] == (uint8_t)((2 * M2 + 4096) >> 12), "page contents survive mprotect split");
  pid_t c2 = fork();
  if (c2 == 0) { a[4 * M2] = 7; _exit(0); }
  waitpid(c2, &st, 0);
  CHECK(a[4 * M2] == (uint8_t)((4 * M2) >> 12), "COW after split: parent page unchanged");
  // MADV_FREE / DONTNEED: reads give zero afterwards
  CHECK(madvise(a + 5 * M2, M2, MADV_FREE) == 0, "madvise(MADV_FREE) on anon");
  ok = 1; for (size_t i = 0; i < M2; i += 4096) { uint8_t v = a[5 * M2 + i]; if (v != 0 && v != (uint8_t)((5 * M2 + i) >> 12)) ok = 0; }
  CHECK(ok, "MADV_FREE'd range reads as zero or the old data (Linux: lazy; Pomelo: zero)");
  CHECK(madvise(a + 6 * M2, M2, MADV_DONTNEED) == 0 && a[6 * M2] == 0, "madvise(MADV_DONTNEED) zero-fills");
  CHECK(madvise(a + 7 * M2, M2, MADV_POPULATE_WRITE) == 0, "madvise(MADV_POPULATE_WRITE)");
  f0 = minflt(); a[7 * M2 + 4096 * 9] = 1; CHECK(minflt() == f0, "no fault after POPULATE_WRITE");
  CHECK(madvise(a, M2, 4 /*DONTNEED*/) == 0, "DONTNEED over a hugepage block");
  // file mapping: MADV_FREE must be rejected, sequential/willneed accepted
  char path[] = "/tmp/thpXXXXXX"; int fd = mkstemp(path); unlink(path);
  CHECK(ftruncate(fd, 4 * M2) == 0, "ftruncate");
  uint8_t *fm = mmap(0, 4 * M2, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(fm != MAP_FAILED, "mmap shared file");
  CHECK(madvise(fm, 4 * M2, MADV_FREE) == -1, "MADV_FREE on a file mapping is EINVAL");
  CHECK(madvise(fm, 4 * M2, 2 /*SEQUENTIAL*/) == 0 && madvise(fm, 4 * M2, 3 /*WILLNEED*/) == 0, "SEQUENTIAL / WILLNEED on file");
  // move_pages query of a touched page: node >= 0
  void *pg[2] = { a + M2, a + M2 }; int stat[2] = { -99, -99 };
  long r = syscall(SYS_move_pages, 0, 1, pg, NULL, stat, 0);
  CHECK(r == 0 && stat[0] >= 0, "move_pages(query) reports a node for a resident page");
  // sysfs
  char buf[128] = {0}; int sf = open("/sys/kernel/mm/transparent_hugepage/enabled", O_RDONLY);
  if (sf >= 0) { read(sf, buf, sizeof buf - 1); printf("INFO thp enabled: %s", buf); }
  CHECK(sf >= 0 && strstr(buf, "["), "/sys/kernel/mm/transparent_hugepage/enabled readable");
  printf("%s: %d failure(s)\n", fails ? "FAILED" : "PASSED", fails);
  return fails != 0;
}
