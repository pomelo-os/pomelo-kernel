/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Repetition to shake out leaks: fork+exec, descriptors, pipes, mappings, files. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define EXEC_ROUNDS 150
#define FD_ROUNDS   500
#define PIPE_ROUNDS 300
#define MAP_ROUNDS  200
#define FORK_ROUNDS 100
#define FILE_ROUNDS 100

static void stress_exec(void)
{
    char path[512];
    snprintf(path, sizeof path, "%s", bin_path("hello_raw"));
    if (access(path, X_OK) != 0) {
        printf("t_stress: %s missing, skipping fork+exec rounds\n", path);
        return;
    }
    int bad = 0;
    for (int i = 0; i < EXEC_ROUNDS; i++) {
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            /* Keep the console quiet: 150 greetings would only slow the serial port. */
            int nul = open("/dev/null", O_WRONLY);
            if (nul < 0 || dup2(nul, 1) != 1)
                _exit(100);
            close(nul);
            char *argv[] = { path, NULL };
            char *envp[] = { NULL };
            execve(path, argv, envp);
            _exit(101);
        }
        if (!exited_with(wait_for(pid), 0))
            bad++;
    }
    CHECK(bad == 0);
}

static void stress_fds(void)
{
    int first = open("/dev/null", O_RDONLY);
    REQUIRE(first >= 0);
    close(first);
    int bad = 0;
    for (int i = 0; i < FD_ROUNDS; i++) {
        int fd = open(i & 1 ? "/dev/zero" : "/dev/null", O_RDONLY);
        int d = dup(fd);
        if (fd != first || d != first + 1)      /* numbers are recycled, never leaked */
            bad++;
        close(d);
        close(fd);
    }
    CHECK(bad == 0);

    bad = 0;
    for (int i = 0; i < PIPE_ROUNDS; i++) {
        int p[2];
        char buf[8];
        if (pipe(p) != 0) {
            bad++;
            break;
        }
        if (p[0] != first || p[1] != first + 1)
            bad++;
        if (write(p[1], "stress", 6) != 6 || read(p[0], buf, sizeof buf) != 6)
            bad++;
        /* Every third pipe is abandoned with unread data in it. */
        if (i % 3 == 0 && write(p[1], "left", 4) != 4)
            bad++;
        close(p[0]);
        close(p[1]);
    }
    CHECK(bad == 0);
}

static void stress_maps(void)
{
    int bad = 0;
    for (int i = 0; i < MAP_ROUNDS; i++) {
        size_t len = (size_t)(1 + i % 32) * 4096;
        unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            bad++;
            break;
        }
        for (size_t off = 0; off < len; off += 4096)
            if (p[off] != 0)
                bad++;                          /* recycled memory must come back zeroed */
        memset(p, 0xee, len);
        if (munmap(p, len) != 0)
            bad++;
    }
    CHECK(bad == 0);

    for (int i = 0; i < 50; i++) {
        char *m = malloc(300000 + (size_t)i * 1000);
        REQUIRE(m != NULL);
        memset(m, i, 300000);
        free(m);
    }
}

/* Forks from a parent with plenty of dirty memory; children touch some of it. */
static void stress_fork(void)
{
    size_t len = 1u << 20;
    unsigned char *mem = malloc(len);
    REQUIRE(mem != NULL);
    memset(mem, 0x5a, len);
    int bad = 0;
    for (int i = 0; i < FORK_ROUNDS; i++) {
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            int intact = mem[0] == 0x5a && mem[len - 1] == 0x5a;
            if (i % 2)
                memset(mem + (size_t)(i % 16) * 65536, i, 65536);
            _exit(intact ? i % 200 : 255);
        }
        if (!exited_with(wait_for(pid), i % 200))
            bad++;
    }
    CHECK(bad == 0);
    for (size_t off = 0; off < len; off += 4096)
        if (mem[off] != 0x5a)
            bad++;
    CHECK(bad == 0);
    free(mem);

    /* A batch alive at the same time. */
    enum { BATCH = 16 };
    pid_t pids[BATCH];
    for (int i = 0; i < BATCH; i++) {
        pids[i] = fork();
        REQUIRE(pids[i] >= 0);
        if (pids[i] == 0) {
            volatile unsigned long x = 0;
            for (int k = 0; k < 20000; k++)
                x += (unsigned long)k;
            _exit(i);
        }
    }
    for (int i = 0; i < BATCH; i++)
        CHECK_CHILD_EXIT(pids[i], i);
}

static void stress_files(void)
{
    char dir[64], path[128];
    static char block[8192];
    int bad = 0;
    snprintf(dir, sizeof dir, "/tmp/t_stress.%d", (int)getpid());
    REQUIRE(mkdir(dir, 0755) == 0);
    memset(block, 'q', sizeof block);
    for (int i = 0; i < FILE_ROUNDS; i++) {
        snprintf(path, sizeof path, "%s/f%d", dir, i % 10);
        int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd < 0) {
            bad++;
            continue;
        }
        size_t len = (size_t)(i * 97) % sizeof block + 1;
        if (write(fd, block, len) != (ssize_t)len)
            bad++;
        struct stat st;
        if (fstat(fd, &st) != 0 || (size_t)st.st_size != len)
            bad++;
        close(fd);
        if (i % 10 >= 5 && unlink(path) != 0)
            bad++;
    }
    for (int i = 0; i < 5; i++) {
        snprintf(path, sizeof path, "%s/f%d", dir, i);
        if (unlink(path) != 0)
            bad++;
    }
    CHECK(bad == 0);
    CHECK(rmdir(dir) == 0);
}

int main(void)
{
    TEST_INIT("t_stress");
    stress_exec();
    stress_fds();
    stress_maps();
    stress_fork();
    stress_files();
    TEST_DONE();
}
