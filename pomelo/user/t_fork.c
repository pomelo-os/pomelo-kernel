/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* fork / waitpid: exit codes, copy-on-write isolation, process trees. */
#include "test.h"
#include <sys/mman.h>

#define MAP_LEN (4u << 20)
#define HEAP_LEN 65536
#define PG 4096

static int g_data[1024] = { 1, 2, 3 };     /* .data */
static int g_bss[1024];                    /* .bss  */

static int all_bytes(const unsigned char *p, size_t len, size_t step, unsigned char v)
{
    for (size_t i = 0; i < len; i += step)
        if (p[i] != v)
            return 0;
    return 1;
}

static void test_exit_codes(void)
{
    static const int codes[] = { 0, 1, 42, 127, 255 };
    for (size_t i = 0; i < sizeof codes / sizeof codes[0]; i++) {
        pid_t parent = getpid();
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            CHILD_CHECK(getpid() != parent, 201);
            CHILD_CHECK(getppid() == parent, 202);
            _exit(codes[i]);
        }
        CHECK(pid != parent && pid > 0);
        int st = -1;
        pid_t r = waitpid(pid, &st, 0);
        CHECK(r == pid);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == codes[i]);
    }
    /* Nothing left to wait for. */
    errno = 0;
    CHECK(waitpid(-1, NULL, 0) == -1 && errno == ECHILD);
    errno = 0;
    CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
}

/* Both sides scribble over every kind of memory while the other is alive. */
static void test_cow(void)
{
    volatile unsigned char stack_buf[8192];
    unsigned char *heap = malloc(HEAP_LEN);
    unsigned char *map = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int to_child[2], to_parent[2];
    char c;

    REQUIRE(heap && map != MAP_FAILED);
    REQUIRE(pipe(to_child) == 0 && pipe(to_parent) == 0);
    memset((void *)stack_buf, 0x11, sizeof stack_buf);
    memset(heap, 0x22, HEAP_LEN);
    memset(map, 0x33, MAP_LEN / 2);        /* second half stays untouched (zero) pre-fork */
    g_data[0] = 0x44;
    g_bss[1023] = 0x55;

    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(to_child[1]);
        close(to_parent[0]);
        /* The child starts with an exact copy... */
        CHILD_CHECK(all_bytes((const unsigned char *)stack_buf, sizeof stack_buf, 1, 0x11), 10);
        CHILD_CHECK(all_bytes(heap, HEAP_LEN, 1, 0x22), 11);
        CHILD_CHECK(all_bytes(map, MAP_LEN / 2, 1, 0x33), 12);
        CHILD_CHECK(all_bytes(map + MAP_LEN / 2, MAP_LEN / 2, 1, 0), 13);
        CHILD_CHECK(g_data[0] == 0x44 && g_data[1] == 2 && g_bss[1023] == 0x55, 14);
        /* ...then overwrites all of it. */
        memset((void *)stack_buf, 0xc1, sizeof stack_buf);
        memset(heap, 0xc2, HEAP_LEN);
        memset(map, 0xc3, MAP_LEN);
        g_data[0] = 0xc4;
        g_bss[1023] = 0xc5;
        CHILD_CHECK(write(to_parent[1], "c", 1) == 1, 15);
        /* Wait for the parent to scribble too, then make sure ours survived. */
        CHILD_CHECK(read(to_child[0], &c, 1) == 1, 16);
        CHILD_CHECK(all_bytes((const unsigned char *)stack_buf, sizeof stack_buf, 1, 0xc1), 17);
        CHILD_CHECK(all_bytes(heap, HEAP_LEN, 1, 0xc2), 18);
        CHILD_CHECK(all_bytes(map, MAP_LEN, 1, 0xc3), 19);
        CHILD_CHECK(g_data[0] == 0xc4 && g_bss[1023] == 0xc5, 20);
        _exit(0);
    }
    close(to_child[0]);
    close(to_parent[1]);
    CHECK(read(to_parent[0], &c, 1) == 1 && c == 'c');
    /* The child's writes must not show through. */
    CHECK(all_bytes((const unsigned char *)stack_buf, sizeof stack_buf, 1, 0x11));
    CHECK(all_bytes(heap, HEAP_LEN, 1, 0x22));
    CHECK(all_bytes(map, MAP_LEN / 2, 1, 0x33));
    CHECK(all_bytes(map + MAP_LEN / 2, MAP_LEN / 2, 1, 0));
    CHECK(g_data[0] == 0x44 && g_bss[1023] == 0x55);
    /* Now the parent writes while the child still shares the pages. */
    memset((void *)stack_buf, 0xa1, sizeof stack_buf);
    memset(heap, 0xa2, HEAP_LEN);
    memset(map, 0xa3, MAP_LEN);
    g_data[0] = 0xa4;
    g_bss[1023] = 0xa5;
    CHECK(write(to_child[1], "p", 1) == 1);
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(all_bytes((const unsigned char *)stack_buf, sizeof stack_buf, 1, 0xa1));
    CHECK(all_bytes(heap, HEAP_LEN, 1, 0xa2));
    CHECK(all_bytes(map, MAP_LEN, 1, 0xa3));
    CHECK(g_data[0] == 0xa4 && g_bss[1023] == 0xa5);
    close(to_child[1]);
    close(to_parent[0]);

    /* A read-only page stays read-only-shared, and the mapping layout is inherited. */
    CHECK(mprotect(map, PG, PROT_READ) == 0);
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        CHILD_CHECK(map[0] == 0xa3, 30);
        CHILD_CHECK(munmap(map, MAP_LEN) == 0, 31);     /* child's unmap is private too */
        _exit(0);
    }
    CHECK_CHILD_EXIT(pid, 0);
    CHECK(map[0] == 0xa3 && map[MAP_LEN - 1] == 0xa3);
    CHECK(munmap(map, MAP_LEN) == 0);
    free(heap);
}

/* Each node forks two children per level; exit code = number of nodes in its subtree. */
static int tree(int depth)
{
    int count = 1;
    pid_t kids[2];
    if (depth == 0)
        return 1;
    for (int i = 0; i < 2; i++) {
        kids[i] = fork();
        if (kids[i] < 0)
            return 100;
        if (kids[i] == 0)
            _exit(tree(depth - 1));
    }
    for (int i = 0; i < 2; i++) {
        int st = wait_for(kids[i]);
        if (st == -1 || !WIFEXITED(st))
            return 101;
        count += WEXITSTATUS(st);
    }
    return count;
}

static void test_tree(void)
{
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
        _exit(tree(3));
    CHECK_CHILD_EXIT(pid, 15);              /* 1 + 2 + 4 + 8 */
}

static void test_sequential(void)
{
    pid_t me = getpid();
    for (int i = 0; i < 50; i++) {
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0)
            _exit(getppid() == me ? i : 200);
        CHECK_CHILD_EXIT(pid, i);
    }
}

/* Several live children at once, reaped in any order with waitpid(-1). */
static void test_wait_any(void)
{
    enum { N = 8 };
    pid_t pids[N];
    int seen[N] = { 0 };
    int hold[2];
    REQUIRE(pipe(hold) == 0);
    for (int i = 0; i < N; i++) {
        pids[i] = fork();
        REQUIRE(pids[i] >= 0);
        if (pids[i] == 0) {
            char c;
            close(hold[1]);
            while (read(hold[0], &c, 1) == -1 && errno == EINTR)
                ;                           /* blocks until the parent closes its end */
            _exit(50 + i);
        }
    }
    close(hold[0]);
    /* All of them are blocked: WNOHANG must report "nobody yet". */
    int st = 0;
    CHECK(waitpid(-1, &st, WNOHANG) == 0);
    CHECK(waitpid(pids[N - 1], &st, WNOHANG) == 0);
    close(hold[1]);
    for (int n = 0; n < N; n++) {
        pid_t r;
        do
            r = waitpid(-1, &st, 0);
        while (r == -1 && errno == EINTR);
        int idx = -1;
        for (int i = 0; i < N; i++)
            if (pids[i] == r)
                idx = i;
        CHECK(idx >= 0);
        if (idx < 0)
            break;
        CHECK(!seen[idx]);
        seen[idx] = 1;
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 50 + idx);
    }
    errno = 0;
    CHECK(waitpid(-1, &st, 0) == -1 && errno == ECHILD);
    /* Waiting for somebody who is not our child fails. */
    errno = 0;
    CHECK(waitpid(pids[0], &st, 0) == -1 && errno == ECHILD);
}

static void test_vfork(void)
{
    pid_t pid = vfork();
    REQUIRE(pid >= 0);
    if (pid == 0)
        _exit(7);
    CHECK_CHILD_EXIT(pid, 7);
}

int main(void)
{
    TEST_INIT("t_fork");
    test_exit_codes();
    test_cow();
    test_tree();
    test_sequential();
    test_wait_any();
    test_vfork();
    TEST_DONE();
}
