/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* execve: argv/envp fidelity, errors, close-on-exec, #! scripts. */
#include "test.h"
#include <fcntl.h>
#include <sys/stat.h>

extern char **environ;

static const char *self;

static char *const want_argv_tail[] = { "--child-args", "second arg with spaces", "", "tab\there", NULL };
static char *const want_env[] = { "POMELO_A=1", "EMPTY=", "SPACED=x y z", NULL };

/* Re-exec'd copy: verify we received exactly what the parent passed. */
static int child_args(int argc, char **argv)
{
    if (argc != 6)
        return 10;
    for (int i = 0; want_argv_tail[i]; i++)
        if (strcmp(argv[1 + i], want_argv_tail[i]) != 0)
            return 11 + i;
    if (argv[argc] != NULL)
        return 15;
    /* argv[5] is the pid of the process that called execve: exec must keep the pid. */
    if (atoi(argv[5]) != (int)getpid())
        return 16;
    int n = 0;
    while (environ[n])
        n++;
    if (n != 3)
        return 17;
    for (int i = 0; i < 3; i++)
        if (strcmp(environ[i], want_env[i]) != 0)
            return 18 + i;
    return 0;
}

/* Re-exec'd copy: the O_CLOEXEC fd must be gone, the plain one must still work. */
static int child_fds(char **argv)
{
    int cloexec_fd = atoi(argv[2]), plain_fd = atoi(argv[3]);
    char buf[16];
    errno = 0;
    if (fcntl(cloexec_fd, F_GETFD) != -1 || errno != EBADF)
        return 30;
    if (fcntl(plain_fd, F_GETFD) != 0)
        return 31;
    if (read(plain_fd, buf, sizeof buf) != 7 || memcmp(buf, "payload", 7) != 0)
        return 32;
    return 0;
}

static void test_args(void)
{
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        char pidbuf[16];
        snprintf(pidbuf, sizeof pidbuf, "%d", (int)getpid());
        char *argv[] = { (char *)self, want_argv_tail[0], want_argv_tail[1], want_argv_tail[2],
                         want_argv_tail[3], pidbuf, NULL };
        execve(self, argv, want_env);
        _exit(120);
    }
    CHECK_CHILD_EXIT(pid, 0);
}

static void test_errors(void)
{
    char *argv[] = { "x", NULL };
    char *envp[] = { NULL };
    char path[64];

    errno = 0;
    CHECK(execve("/nonexistent/prog", argv, envp) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(execve("/tmp/t_exec-no-such-file", argv, envp) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(execve("/tmp", argv, envp) == -1 && errno == EACCES);    /* a directory */

    /* An executable file that is neither ELF nor a script. */
    snprintf(path, sizeof path, "/tmp/t_exec.%d.junk", (int)getpid());
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    REQUIRE(fd >= 0);
    CHECK(write(fd, "this is not a program\n", 22) == 22);
    close(fd);
    errno = 0;
    CHECK(execve(path, argv, envp) == -1 && errno == ENOEXEC);
    CHECK(unlink(path) == 0);

    /* A failed exec leaves the caller fully intact. */
    CHECK(getpid() > 0 && strcmp(t_name, "t_exec") == 0);
}

static void test_cloexec(void)
{
    int p[2];
    REQUIRE(pipe(p) == 0);
    CHECK(write(p[1], "payload", 7) == 7);
    int cloexec_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    REQUIRE(cloexec_fd >= 0);
    CHECK(fcntl(cloexec_fd, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(p[0], F_GETFD) == 0);

    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", cloexec_fd);
        snprintf(b, sizeof b, "%d", p[0]);
        char *argv[] = { (char *)self, "--child-fds", a, b, NULL };
        execve(self, argv, environ);
        _exit(120);
    }
    CHECK_CHILD_EXIT(pid, 0);

    /* FD_CLOEXEC set later through fcntl(F_SETFD) behaves the same. */
    CHECK(write(p[1], "payload", 7) == 7);
    int late = dup(cloexec_fd);
    REQUIRE(late >= 0);
    CHECK(fcntl(late, F_GETFD) == 0);                   /* dup() clears the flag */
    CHECK(fcntl(late, F_SETFD, FD_CLOEXEC) == 0);
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", late);
        snprintf(b, sizeof b, "%d", p[0]);
        char *argv[] = { (char *)self, "--child-fds", a, b, NULL };
        execve(self, argv, environ);
        _exit(120);
    }
    CHECK_CHILD_EXIT(pid, 0);
    close(late);
    close(cloexec_fd);
    close(p[0]);
    close(p[1]);
}

/* Run argv with stdout captured; returns the wait status. */
static int run_capture(const char *path, char *const argv[], char *out, size_t cap)
{
    int p[2];
    REQUIRE(pipe(p) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        dup2(p[1], 1);
        close(p[0]);
        close(p[1]);
        execve(path, argv, environ);
        _exit(120);
    }
    close(p[1]);
    ssize_t n = read_all(p[0], out, cap - 1);
    out[n < 0 ? 0 : n] = 0;
    close(p[0]);
    return wait_for(pid);
}

static void test_script(void)
{
    char path[64], out[256];
    static const char script[] = "#!/bin/sh\necho \"script-ok $1 $2\"\nexit 5\n";

    if (access("/bin/sh", X_OK) != 0) {
        printf("t_exec: no /bin/sh, skipping the #! script sub-test\n");
        return;
    }
    snprintf(path, sizeof path, "/tmp/t_exec.%d.sh", (int)getpid());
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    REQUIRE(fd >= 0);
    CHECK(write(fd, script, sizeof script - 1) == (ssize_t)(sizeof script - 1));
    close(fd);

    char *argv[] = { path, "one", "two words", NULL };
    int st = run_capture(path, argv, out, sizeof out);
    CHECK(exited_with(st, 5));
    CHECK(strcmp(out, "script-ok one two words\n") == 0);
    if (strcmp(out, "script-ok one two words\n") != 0)
        printf("t_exec: script printed \"%s\" (status %#x)\n", out, st);
    CHECK(unlink(path) == 0);
}

/* exec of a different program, with its output checked. */
static void test_other_program(void)
{
    char out[256], path[512];
    snprintf(path, sizeof path, "%s", bin_path("hello_raw"));
    if (access(path, X_OK) != 0) {
        printf("t_exec: %s missing, skipping\n", path);
        return;
    }
    char *argv[] = { path, NULL };
    int st = run_capture(path, argv, out, sizeof out);
    CHECK(exited_with(st, 0));
    CHECK(strcmp(out, "hello from a raw Linux syscall (no libc)\n") == 0);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-args") == 0)
        return child_args(argc, argv);
    if (argc == 4 && strcmp(argv[1], "--child-fds") == 0)
        return child_fds(argv);

    TEST_INIT("t_exec");
    self = strchr(argv[0], '/') ? argv[0] : bin_path("t_exec");
    test_args();
    test_errors();
    test_cloexec();
    test_script();
    test_other_program();
    TEST_DONE();
}
