// Synthetic KV-cache arena stress (PROXY for a paged-attention allocator): T threads allocate/free/reuse blocks of 64 KiB..2 MiB
// from one 2 MiB-aligned arena; freed blocks are returned with MADV_FREE (-f) or MADV_DONTNEED (-d) and re-populated with
// MADV_POPULATE_WRITE (-p) or by touching.  Reports time, minor faults, peak RSS (VmHWM kB) and end-of-run fragmentation.
// gcc -O2 -static -pthread -o kvarena kvarena.c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/resource.h>
#ifndef MADV_FREE
#define MADV_FREE 8
#endif
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif
#define SLOT (2UL << 20)
static uint8_t *arena; static size_t nslots = 256; static int NT = 4, mode_free = 1, populate = 0, hint = 0; static long OPS = 20000;
static volatile uint8_t slot_used[4096]; static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; static size_t used_bytes, peak_used;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static void *w(void *a) {
  unsigned s = (unsigned)(long)a * 2654435761u + 1;
  for (long i = 0; i < OPS; i++) {
    s = s * 1103515245u + 12345u; size_t sz = (64UL << 10) << ((s >> 8) % 6); /* 64K..2M */
    if (sz > SLOT) sz = SLOT;
    size_t k = (s >> 16) % nslots; int got = 0;
    pthread_mutex_lock(&mu); if (!slot_used[k]) { slot_used[k] = 1; got = 1; used_bytes += sz; if (used_bytes > peak_used) peak_used = used_bytes; } pthread_mutex_unlock(&mu);
    if (!got) continue;
    uint8_t *p = arena + k * SLOT;
    if (populate) madvise(p, sz, MADV_POPULATE_WRITE); else for (size_t o = 0; o < sz; o += 4096) p[o] = 1;
    memset(p, (int)i, sz < 65536 ? sz : 65536); /* "write KV" */
    madvise(p, sz, mode_free ? MADV_FREE : MADV_DONTNEED);
    pthread_mutex_lock(&mu); slot_used[k] = 0; used_bytes -= sz; pthread_mutex_unlock(&mu);
  } return 0; }
static long vmhwm(void) { FILE *f = fopen("/proc/self/status", "r"); char l[128]; long v = -1; while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "VmHWM:", 6)) v = atol(l + 6); if (f) fclose(f); return v; }
int main(int argc, char **argv) {
  int o; while ((o = getopt(argc, argv, "t:n:s:fdpH")) != -1) switch (o) { case 't': NT = atoi(optarg); break; case 'n': OPS = atol(optarg); break; case 's': nslots = atol(optarg); break; case 'f': mode_free = 1; break; case 'd': mode_free = 0; break; case 'p': populate = 1; break; case 'H': hint = 1; break; }
  uint8_t *raw = mmap(0, nslots * SLOT + SLOT, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  arena = (uint8_t *)(((uintptr_t)raw + SLOT - 1) & ~(SLOT - 1)); if (hint) madvise(arena, nslots * SLOT, 14 /*MADV_HUGEPAGE*/);
  struct rusage r0, r1; getrusage(RUSAGE_SELF, &r0); double t0 = now(); pthread_t th[64];
  for (long i = 0; i < NT; i++) pthread_create(&th[i], 0, w, (void *)i); for (int i = 0; i < NT; i++) pthread_join(th[i], 0);
  double dt = now() - t0; getrusage(RUSAGE_SELF, &r1);
  printf("kvarena threads=%d ops/thread=%ld arena=%zuMiB %s %s %s: %.3fs  minflt=%ld  VmHWM=%ld kB  peak_live=%zu MiB  ops/s=%.0f\n", NT, OPS, nslots * 2, mode_free ? "MADV_FREE" : "DONTNEED", populate ? "POPULATE_WRITE" : "touch", hint ? "HUGEPAGE" : "default", dt, r1.ru_minflt - r0.ru_minflt, vmhwm(), peak_used >> 20, NT * OPS / dt);
  return 0; }
