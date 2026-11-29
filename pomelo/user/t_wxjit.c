/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* PR_POMELO_ALLOW_WX: the opt-in that lets a JIT compiler (Mono) have writable+executable anonymous memory.
 * Default stays strict W^X; the flag is inherited by fork and exec; files and shared mappings stay refused. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#define PR_POMELO_ALLOW_WX 0x504f4d58
#define RWX (PROT_READ | PROT_WRITE | PROT_EXEC)
static const unsigned char code[] = { 0xb8, 42, 0, 0, 0, 0xc3 }; /* mov eax,42 ; ret */

static int jit_works(void)
{
    unsigned char *m = mmap(NULL, 4096, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 0;
    memcpy(m, code, sizeof code);
    int r = ((int (*)(void))m)();
    m[1] = 7;                                  /* patch it while it is executable */
    r += ((int (*)(void))m)() * 100;
    munmap(m, 4096);
    return r == 42 + 700;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return jit_works() ? 0 : 3;   /* after exec: flag must still be set */
    TEST_INIT("t_wxjit");
    /* strict by default */
    CHECK(mmap(NULL, 4096, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EACCES);
    void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(rw != MAP_FAILED && mprotect(rw, 4096, RWX) == -1 && errno == EACCES);
    /* the W^X-preserving way (what CoreCLR's DOTNET_EnableWriteXorExecute=1 does): one memfd mapped twice, RW and RX */
    {
        int mfd = memfd_create("jit", 0);
        CHECK(mfd >= 0 && ftruncate(mfd, 8192) == 0);
        unsigned char *w = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        unsigned char *x = mmap(NULL, 8192, PROT_READ | PROT_EXEC, MAP_SHARED, mfd, 0);
        CHECK(w != MAP_FAILED && x != MAP_FAILED && w != x);
        if (w != MAP_FAILED && x != MAP_FAILED) {
            memcpy(w, code, sizeof code);
            CHECK(((int (*)(void))x)() == 42);
            w[1] = 9;                               /* patch through the writable alias, run through the other */
            CHECK(((int (*)(void))x)() == 9);
            CHECK(mmap(NULL, 4096, RWX, MAP_SHARED, mfd, 0) == MAP_FAILED);
        }
        close(mfd);
    }
    CHECK(prctl(PR_POMELO_ALLOW_WX, 1, 0, 0, 0) == 0);          /* returns the old setting */
    CHECK(jit_works());
    CHECK(mprotect(rw, 4096, RWX) == 0);
    memcpy(rw, code, sizeof code);
    CHECK(((int (*)(void))rw)() == 42);
    CHECK(mprotect(rw, 4096, PROT_READ | PROT_EXEC) == 0 && mprotect(rw, 4096, RWX) == 0);
    /* MAP_32BIT (Mono's code manager) */
    unsigned char *low = mmap(NULL, 65536, RWX, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    CHECK(low != MAP_FAILED && (unsigned long)low < 0x100000000UL);
    /* only anonymous private memory: files and shared mappings are still refused */
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd >= 0) {
        CHECK(mmap(NULL, 4096, RWX, MAP_PRIVATE, fd, 0) == MAP_FAILED);
        close(fd);
    }
    CHECK(mmap(NULL, 4096, RWX, MAP_SHARED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
    /* inherited by fork and exec */
    pid_t pid = fork();
    if (pid == 0) _exit(jit_works() ? 0 : 2);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    pid = fork();
    if (pid == 0) { execl("/proc/self/exe", "t_wxjit", "child", (char *)NULL); _exit(9); }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* and back to strict */
    CHECK(prctl(PR_POMELO_ALLOW_WX, 0, 0, 0, 0) == 1);
    CHECK(mmap(NULL, 4096, RWX, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EACCES);
    TEST_DONE();
}
