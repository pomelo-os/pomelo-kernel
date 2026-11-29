/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Exercises mmap / munmap / mprotect / brk semantics. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define CHECK(cond) do { if (!(cond)) { printf("mem: FAILED %s (line %d)\n", #cond, __LINE__); return 1; } } while (0)

int main(void)
{
    const size_t pg = 4096, len = 64 * pg;
    unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    for (size_t i = 0; i < len; i++)
        CHECK(p[i] == 0);                           /* fresh memory is zero-filled */
    memset(p, 0xab, len);

    /* Punch a hole, then map it again: old contents must be gone. */
    CHECK(munmap(p + 16 * pg, 16 * pg) == 0);
    unsigned char *q = mmap(p + 16 * pg, 16 * pg, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(q == p + 16 * pg);
    CHECK(q[0] == 0 && q[16 * pg - 1] == 0);
    CHECK(p[16 * pg - 1] == 0xab && p[32 * pg] == 0xab);

    /* mprotect: data survives a round trip through read-only and PROT_NONE. */
    CHECK(mprotect(p, pg, PROT_READ) == 0);
    CHECK(p[0] == 0xab);
    CHECK(mprotect(p, pg, PROT_NONE) == 0);
    CHECK(mprotect(p, pg, PROT_READ | PROT_WRITE) == 0);
    CHECK(p[0] == 0xab);
    p[0] = 1;

    /* MAP_FIXED_NOREPLACE must refuse an occupied range. */
    CHECK(mmap(p, pg, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED);
    /* mprotect over a hole fails. */
    CHECK(munmap(p + 40 * pg, pg) == 0);
    CHECK(mprotect(p + 39 * pg, 3 * pg, PROT_READ) == -1);
    CHECK(munmap(p, len) == 0);

    /* A huge lazy mapping costs nothing until touched. */
    size_t huge = (size_t)64 << 30;
    unsigned char *h = mmap(NULL, huge, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    CHECK(h != MAP_FAILED);
    h[0] = 1; h[huge / 2] = 2; h[huge - 1] = 3;
    CHECK(h[0] + h[huge / 2] + h[huge - 1] == 6);
    CHECK(munmap(h, huge) == 0);

    /* brk grows and shrinks. */
    char *b0 = sbrk(0);
    CHECK(sbrk(1 << 20) == b0);
    memset(b0, 7, 1 << 20);
    CHECK(sbrk(-(1 << 20)) != (void *)-1);
    CHECK(sbrk(0) == b0);

    printf("mem: mmap/munmap/mprotect/brk all behave\n");
    return 0;
}
