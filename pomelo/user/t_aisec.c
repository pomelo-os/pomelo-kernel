/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 The Pomelo OS authors
 */
/* Kernel-side hardening used by the AI service sandbox (docs/ai-security.md): resource limits that are enforced (AS, DATA, NOFILE, NPROC, CPU,
 * hard limits only raisable by root), chroot (".." and absolute symlinks cannot leave, no /proc, root only), seccomp filters that also see the
 * lock-free system calls and filters armed for the next execve, root-only /proc files and dmesg, privileged ports, oom_score_adj.
 * Needs root (it drops privileges in children).
 */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <netinet/in.h>

#define PR_POMELO_SECCOMP_EXEC 0x504f4d53

static void drop(void)
{
    if (setgroups(0, NULL) || setresgid(6100, 6100, 6100) || setresuid(6100, 6100, 6100)) _exit(100);
}
static void lim(int r, rlim_t v)
{
    struct rlimit rl = { v, v };
    if (setrlimit(r, &rl)) _exit(101);
}
/* run fn in a child as uid 6100; returns its raw wait status */
static int as_user(int (*fn)(void))
{
    pid_t p = fork();
    if (p == 0) {
        drop();
        _exit(fn());
    }
    return wait_for(p);
}
#define EXPECT_EXIT(st, code) exited_with((st), (code))

static int c_as(void)
{
    lim(RLIMIT_AS, 96 << 20);
    void *a = mmap(0, 16 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHILD_CHECK(a != MAP_FAILED, 1);
    void *b = mmap(0, 128 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHILD_CHECK(b == MAP_FAILED && errno == ENOMEM, 2);
    void *c = mmap(0, 128 << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); /* address space counts, not access */
    CHILD_CHECK(c == MAP_FAILED, 3);
    CHILD_CHECK(sbrk(200 << 20) == (void *)-1, 4);
    void *d = mremap(a, 16 << 20, 200 << 20, MREMAP_MAYMOVE);
    CHILD_CHECK(d == MAP_FAILED, 5);
    struct rlimit rl;
    CHILD_CHECK(getrlimit(RLIMIT_AS, &rl) == 0 && rl.rlim_cur == (96 << 20) && rl.rlim_max == (96 << 20), 6);
    rl.rlim_cur = rl.rlim_max = 1 << 30;
    CHILD_CHECK(setrlimit(RLIMIT_AS, &rl) == -1 && errno == EPERM, 7); /* a hard limit cannot be raised without root */
    /* inherited by a child and kept across exec */
    pid_t p = fork();
    if (p < 0) printf("  as: fork failed: %s\n", strerror(errno));
    if (p == 0) {
        void *e = mmap(0, 128 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        struct rlimit r2;
        getrlimit(RLIMIT_AS, &r2);
        if (e != MAP_FAILED) printf("  as: forked child mapped 128M with limit %ld/%ld\n", (long)r2.rlim_cur, (long)r2.rlim_max);
        _exit(e == MAP_FAILED ? 0 : 1);
    }
    { int gs = wait_for(p); if (!EXPECT_EXIT(gs, 0)) printf("  as: forked child status %#x pid %d\n", gs, (int)p); CHILD_CHECK(EXPECT_EXIT(gs, 0), 8); }
    p = fork();
    if (p == 0) {
        execl("/proc/self/exe", "t_aisec", "as-exec", (char *)0);
        printf("  as: exec failed: %s\n", strerror(errno));
        _exit(2);
    }
    { int st2 = -1; pid_t r = waitpid(p, &st2, 0); int e = errno; if (!(r == p && EXPECT_EXIT(st2, 0))) printf("  as: exec child %d: waitpid=%d errno=%d status=%#x\n", (int)p, (int)r, e, st2); CHILD_CHECK(r == p && EXPECT_EXIT(st2, 0), 9); }
    return 0;
}
static int c_data(void)
{
    lim(RLIMIT_DATA, 32 << 20);
    void *a = mmap(0, 64 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHILD_CHECK(a == MAP_FAILED && errno == ENOMEM, 1);
    void *b = mmap(0, 64 << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); /* not private writable data */
    CHILD_CHECK(b != MAP_FAILED, 2);
    void *c = mmap(0, 16 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHILD_CHECK(c != MAP_FAILED, 3);
    return 0;
}
static int c_nofile(void)
{
    lim(RLIMIT_NOFILE, 24);
    int n = 0, e = 0;
    for (;;) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) { e = errno; break; }
        n++;
    }
    CHILD_CHECK(e == EMFILE && n >= 15 && n <= 24, 1);
    CHILD_CHECK(dup2(0, 30) == -1 && errno == EBADF, 2);
    CHILD_CHECK(fcntl(0, F_DUPFD, 40) == -1, 3);
    close(5);
    CHILD_CHECK(open("/dev/null", O_RDONLY) == 5, 4); /* a freed slot is usable again */
    return 0;
}
static int c_nproc(void)
{
    lim(RLIMIT_NPROC, 5); /* this process is one of them */
    pid_t kids[8];
    int n = 0;
    errno = 0;
    for (; n < 8; n++) {
        pid_t p = fork();
        if (p == 0) { sleep(5); _exit(0); }
        if (p < 0) break;
        kids[n] = p;
    }
    int e = errno;
    for (int i = 0; i < n; i++) { kill(kids[i], SIGKILL); wait_for(kids[i]); }
    CHILD_CHECK(n >= 1 && n <= 4 && e == EAGAIN, 1);
    return 0;
}
static int c_cpu(void)
{
    struct rlimit rl = { 1, 3 };
    CHILD_CHECK(setrlimit(RLIMIT_CPU, &rl) == 0, 1);
    for (volatile unsigned long i = 0;; i++) {}
    return 0;
}

static int sec_filter(int nr, int act)
{
    /* allow everything except `nr`, which gets `act` */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, act),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { 4, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
}
static int c_seccomp_fast(void)
{
    /* getuid, getppid and gettid take a lock-free path: the filter must still see them */
    CHILD_CHECK(sec_filter(SYS_getppid, SECCOMP_RET_ERRNO | EPERM) == 0, 1);
    errno = 0;
    CHILD_CHECK(syscall(SYS_getppid) == -1 && errno == EPERM, 2);
    CHILD_CHECK(syscall(SYS_getuid) == 6100, 3);
    return 0;
}
static int c_seccomp_fast_write(void)
{
    /* write(2) is lock-free too: deny it and it must fail */
    CHILD_CHECK(sec_filter(SYS_write, SECCOMP_RET_ERRNO | EACCES) == 0, 1);
    errno = 0;
    CHILD_CHECK(write(1, "x", 1) == -1 && errno == EACCES, 2);
    return 0;
}
static int c_seccomp_args(void)
{
    /* a rule that looks at an argument must not be cached as "always allowed": write(99, ...) is refused, write(1, ...) is not */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 16),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 99, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { 6, f };
    CHILD_CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, 1);
    CHILD_CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) == 0, 2);
    errno = 0;
    CHILD_CHECK(write(99, "x", 1) == -1 && errno == EACCES, 3);
    CHILD_CHECK(write(1, "", 0) == 0, 4);
    CHILD_CHECK(syscall(SYS_getuid) == 6100, 5);
    return 0;
}
static int c_seccomp_arm(const char *self)
{
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { 4, f };
    CHILD_CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, 1);
    CHILD_CHECK(prctl(PR_POMELO_SECCOMP_EXEC, &prog, 0, 0, 0) == 0, 2);
    CHILD_CHECK(syscall(SYS_getppid) > 0, 3);                 /* not active before the exec */
    CHILD_CHECK(prctl(PR_GET_SECCOMP) == 0, 4);
    execl(self, "t_aisec", "armed", (char *)0);
    return 5;
}

/* ---- chroot ---------------------------------------------------------------------------------------------------------------- */
static int c_chroot_nonroot(void)
{
    return syscall(SYS_chroot, "/tmp") == -1 && errno == EPERM ? 0 : 1;
}
static int chroot_child(void)
{
    int outer = open("/tmp", O_RDONLY | O_DIRECTORY);
    CHILD_CHECK(outer >= 0, 1);
    CHILD_CHECK(chdir("/tmp/t_aisec_jail/a") == 0, 2);
    CHILD_CHECK(chroot("/tmp/t_aisec_jail") == 0, 3);
    /* the old working directory is now outside the root: relative walks start at the root, ".." cannot climb */
    char buf[256];
    CHILD_CHECK(getcwd(buf, sizeof buf) && !strcmp(buf, "/a"), 4);
    CHILD_CHECK(chdir("/") == 0 && getcwd(buf, sizeof buf) && !strcmp(buf, "/"), 5);
    CHILD_CHECK(open("/a/f", O_RDONLY) >= 0, 6);
    CHILD_CHECK(open("/t_aisec_secret", O_RDONLY) < 0 && errno == ENOENT, 7);
    CHILD_CHECK(open("/../../t_aisec_secret", O_RDONLY) < 0, 8);
    CHILD_CHECK(open("../../t_aisec_secret", O_RDONLY) < 0, 9);
    CHILD_CHECK(chdir("../../..") == 0 && getcwd(buf, sizeof buf) && !strcmp(buf, "/"), 10);
    CHILD_CHECK(fchdir(outer) == 0, 11);                     /* the classic escape: a directory fd from before */
    CHILD_CHECK(open("t_aisec_secret", O_RDONLY) < 0, 12);
    CHILD_CHECK(open("../t_aisec_secret", O_RDONLY) < 0, 13);
    CHILD_CHECK(openat(outer, "t_aisec_secret", O_RDONLY) < 0, 14);
    CHILD_CHECK(chdir("/") == 0, 15);
    CHILD_CHECK(open("/esc_abs", O_RDONLY) < 0, 16);         /* absolute symlink is relative to the new root */
    CHILD_CHECK(open("/esc_rel", O_RDONLY) < 0, 17);         /* relative symlink with .. stops at the root */
    CHILD_CHECK(open("/proc/self/status", O_RDONLY) < 0, 18);
    CHILD_CHECK(open("/proc/kmsg", O_RDONLY) < 0, 19);
    CHILD_CHECK(open("/sys/kernel", O_RDONLY) < 0, 20);
    CHILD_CHECK(syscall(SYS_chroot, "/a") == 0, 21);        /* root may nest (and a root process could escape: documented) */
    return 0;
}

/* ---- /proc and friends ---------------------------------------------------------------------------------------------------- */
static int try_open(const char *p, int fl) { int fd = open(p, fl); int e = errno; if (fd >= 0) close(fd); errno = e; return fd; }
static int c_proc(void)
{
    CHILD_CHECK(try_open("/proc/kmsg", O_RDONLY) < 0 && errno == EACCES, 1);
    CHILD_CHECK(try_open("/proc/pomelo_syscalls", O_RDONLY) < 0 && errno == EACCES, 2);
    /* the desktop user session stamps boot stages through pomelo_splash: opening is allowed, but only "mark <stage>" may be written by a non-root user */
    {
        int sfd = open("/proc/pomelo_splash", O_WRONLY);
        CHILD_CHECK(sfd >= 0, 3);
        CHILD_CHECK(write(sfd, "shutdown", 8) < 0 && errno == EPERM, 3);
        CHILD_CHECK(write(sfd, "restart", 7) < 0 && errno == EPERM, 3);
        CHILD_CHECK(write(sfd, "log", 3) < 0 && errno == EPERM, 3);
        CHILD_CHECK(write(sfd, "mark aisec-test", 15) == 15, 3);
        close(sfd);
    }
    CHILD_CHECK(try_open("/proc/kvm", O_RDONLY) < 0 && errno == EACCES, 4);
    CHILD_CHECK(try_open("/proc/1/environ", O_RDONLY) < 0 && errno == EACCES, 5);
    CHILD_CHECK(try_open("/proc/1/maps", O_RDONLY) < 0 && errno == EACCES, 6);
    CHILD_CHECK(try_open("/proc/1/fd", O_RDONLY) < 0 && errno == EACCES, 7);
    CHILD_CHECK(try_open("/proc/1/status", O_RDONLY) >= 0, 8);
    CHILD_CHECK(try_open("/proc/1/stat", O_RDONLY) >= 0, 9);
    CHILD_CHECK(try_open("/proc/self/maps", O_RDONLY) >= 0, 10);
    CHILD_CHECK(try_open("/proc/meminfo", O_RDONLY) >= 0, 11);
    CHILD_CHECK(try_open("/proc/cpuinfo", O_RDONLY) >= 0, 12);
    CHILD_CHECK(syscall(SYS_syslog, 3, 0, 0) == -1 && errno == EPERM, 13);          /* dmesg_restrict */
    /* oom_score_adj: raise yes, lower no */
    int fd = open("/proc/self/oom_score_adj", O_WRONLY);
    CHILD_CHECK(fd >= 0 && write(fd, "500", 3) == 3, 14);
    CHILD_CHECK(write(fd, "100", 3) == -1 && errno == EACCES, 15);
    close(fd);
    char b[16] = "";
    fd = open("/proc/self/oom_score_adj", O_RDONLY);
    CHILD_CHECK(fd >= 0 && read(fd, b, sizeof b) > 0 && atoi(b) == 500, 16);
    close(fd);
    fd = open("/proc/1/oom_score_adj", O_WRONLY);
    CHILD_CHECK(fd < 0 || write(fd, "1000", 4) == -1, 17);                             /* not mine */
    /* privileged ports */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { AF_INET, htons(81), { htonl(0x7f000001) } };
    CHILD_CHECK(bind(s, (void *)&a, sizeof a) == -1 && errno == EACCES, 18);
    a.sin_port = htons(40081);
    CHILD_CHECK(bind(s, (void *)&a, sizeof a) == 0, 19);
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    CHILD_CHECK(syscall(SYS_tgkill, 1, 1, 0) == -1 && errno == EPERM, 21);             /* another user's process */
    CHILD_CHECK(syscall(SYS_tkill, 1, 0) == -1 && errno == EPERM, 22);
    CHILD_CHECK(sched_setaffinity(1, sizeof set, &set) == -1 && errno == EPERM, 20);  /* another user's thread */
    return 0;
}

int main(int argc, char **argv)
{
    TEST_INIT("t_aisec");
    if (argc > 1 && !strcmp(argv[1], "as-exec")) {
        void *e = mmap(0, 128 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (e != MAP_FAILED) printf("  as-exec: mapped 128M\n");
        return e == MAP_FAILED ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "armed")) {
        errno = 0;
        syscall(SYS_getppid); /* must die with SIGSYS here */
        return 7;
    }
    if (geteuid() != 0) { printf("t_aisec: not root, skipped\n"); return 0; }
    char self[256];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    REQUIRE(n > 0);
    self[n] = 0;

    int st;
    st = as_user(c_as); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  as: status %#x\n", st);
    st = as_user(c_data); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  data: status %#x\n", st);
    st = as_user(c_nofile); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  nofile: status %#x\n", st);
    st = as_user(c_nproc); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  nproc: status %#x\n", st);
    st = as_user(c_cpu); CHECK(WIFSIGNALED(st) && (WTERMSIG(st) == SIGXCPU || WTERMSIG(st) == SIGKILL)); if (!WIFSIGNALED(st)) printf("  cpu: status %#x\n", st);
    st = as_user(c_seccomp_fast); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  seccomp fast: status %#x\n", st);
    st = as_user(c_seccomp_args); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  seccomp args: status %#x\n", st);
    st = as_user(c_seccomp_fast_write); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  seccomp write: status %#x\n", st);
    {
        pid_t p = fork();
        if (p == 0) { drop(); _exit(c_seccomp_arm(self)); }
        st = wait_for(p);
        CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
        if (!(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS)) printf("  seccomp arm: status %#x\n", st);
    }
    st = as_user(c_chroot_nonroot); CHECK(EXPECT_EXIT(st, 0));
    /* chroot as root, then drop: the tree is made first */
    mkdir("/tmp/t_aisec_jail", 0755);
    mkdir("/tmp/t_aisec_jail/a", 0755);
    int f = open("/tmp/t_aisec_jail/a/f", O_CREAT | O_WRONLY, 0644);
    if (f >= 0) { (void)!write(f, "x", 1); close(f); }
    f = open("/tmp/t_aisec_secret", O_CREAT | O_WRONLY, 0644);
    if (f >= 0) { (void)!write(f, "SECRET", 6); close(f); }
    unlink("/tmp/t_aisec_jail/esc_abs"); unlink("/tmp/t_aisec_jail/esc_rel");
    CHECK(symlink("/tmp/t_aisec_secret", "/tmp/t_aisec_jail/esc_abs") == 0);
    CHECK(symlink("../../../../../../tmp/t_aisec_secret", "/tmp/t_aisec_jail/esc_rel") == 0);
    {
        pid_t p = fork();
        if (p == 0) _exit(chroot_child());
        st = wait_for(p);
        CHECK(EXPECT_EXIT(st, 0));
        if (!EXPECT_EXIT(st, 0)) printf("  chroot: status %#x (exit code identifies the failing check)\n", st);
    }
    st = as_user(c_proc); CHECK(EXPECT_EXIT(st, 0)); if (!EXPECT_EXIT(st, 0)) printf("  proc: status %#x\n", st);
    /* root still sees everything */
    CHECK(try_open("/proc/kmsg", O_RDONLY) >= 0);
    CHECK(try_open("/proc/pomelo_syscalls", O_RDONLY) >= 0);
    CHECK(try_open("/proc/1/environ", O_RDONLY) >= 0);
    unlink("/tmp/t_aisec_jail/esc_abs"); unlink("/tmp/t_aisec_jail/esc_rel"); unlink("/tmp/t_aisec_jail/a/f");
    rmdir("/tmp/t_aisec_jail/a"); rmdir("/tmp/t_aisec_jail"); unlink("/tmp/t_aisec_secret");
    TEST_DONE();
}
