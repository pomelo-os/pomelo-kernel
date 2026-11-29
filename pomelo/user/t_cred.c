/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Users, permissions and job control.
 *
 * Identity: setuid/setgid/setgroups really change who the process is, the
 * change cannot be undone, and file permissions (including the sticky bit on
 * /tmp) are enforced for the resulting ordinary user.
 * Job control: SIGTSTP/SIGSTOP stop a process, SIGCONT resumes it, the parent
 * sees both through waitpid(WUNTRACED | WCONTINUED), and a blocking call that
 * was stopped and continued carries on instead of failing with EINTR.
 * Also: utimensat on a missing file, and sendfile from a non-regular file.
 *
 * Needs root (it drops privileges in a child); prints a notice and succeeds
 * when run as an ordinary user, e.g. on the build host.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int fails;
#define CK(c) do { errno = 0; if (!(c)) { printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); fails++; } } while (0)
static void nap(int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&t, NULL); }

static int as_user(void)
{
    /* What a login program does to become an ordinary user. */
    if (setgroups(0, NULL) || setgid(1000) || setuid(1000)) return 100;
    int bad = 0;
#define U(c) do { errno = 0; if (!(c)) { printf("FAIL(user) line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); bad++; } } while (0)
    U(getuid() == 1000 && geteuid() == 1000 && getgid() == 1000 && getegid() == 1000);
    uid_t r, e, s; U(getresuid(&r, &e, &s) == 0 && r == 1000 && e == 1000 && s == 1000);
    U(setuid(0) == -1 && errno == EPERM);                       /* no way back */
    U(seteuid(0) == -1 && errno == EPERM);
    U(setgid(0) == -1 && errno == EPERM);
    U(open("/tmp/t_cred.secret", O_RDONLY) == -1 && errno == EACCES);
    U(access("/tmp/t_cred.secret", R_OK) == -1 && errno == EACCES);
    U(open("/tmp/t_cred.public", O_RDONLY) >= 0);
    U(open("/tmp/t_cred.public", O_WRONLY) == -1 && errno == EACCES);
    U(open("/tmp/t_cred.locked/inside", O_RDONLY) == -1 && errno == EACCES);  /* no search permission */
    U(unlink("/tmp/t_cred.secret") == -1 && errno == EPERM);         /* sticky /tmp */
    U(chmod("/tmp/t_cred.public", 0666) == -1 && errno == EPERM);
    U(chown("/tmp/t_cred.public", 1000, 1000) == -1 && errno == EPERM);
    U(mkdir("/t_cred.rootdir", 0755) == -1 && errno == EACCES);      /* / is root's */
    U(open("/dev/fb0", O_RDWR) == -1 && (errno == EACCES || errno == ENODEV));
    int fd = open("/tmp/t_cred.mine", O_CREAT | O_RDWR | O_EXCL, 0600);
    struct stat st;
    U(fd >= 0 && fstat(fd, &st) == 0 && st.st_uid == 1000 && st.st_gid == 1000);
    U(write(fd, "x", 1) == 1 && chmod("/tmp/t_cred.mine", 0644) == 0 && unlink("/tmp/t_cred.mine") == 0);
    U(kill(getppid(), 0) == -1 && errno == EPERM);               /* parent is root's */
    U(kill(getpid(), 0) == 0);
    U(open("/home/user/note", O_CREAT | O_WRONLY, 0644) >= 0 && unlink("/home/user/note") == 0);
    char buf[64] = {0}; FILE *f = fopen("/proc/self/status", "r");
    int saw = 0; while (f && fgets(buf, sizeof buf, f)) if (!strncmp(buf, "Uid:\t1000\t1000", 14)) saw = 1;
    U(saw);
    /* SO_PEERCRED reports the peer's uid/gid (D-Bus' EXTERNAL authentication compares it) */
    int sv[2];
    U(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct ucred uc = {0}; socklen_t ul = sizeof uc;
    U(getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &uc, &ul) == 0 && uc.pid == getpid() && uc.uid == 1000 && uc.gid == 1000);
    return bad;
}

int main(void)
{
    int st; pid_t pid;
    if (getuid() != 0) {
        printf("t_cred: not root, nothing tested\n");
        return 0;
    }
    /* --- identity and permissions --- */
    int fd = open("/tmp/t_cred.secret", O_CREAT | O_WRONLY, 0600); CK(fd >= 0); close(fd);
    fd = open("/tmp/t_cred.public", O_CREAT | O_WRONLY, 0644); CK(fd >= 0); close(fd);
    CK(mkdir("/tmp/t_cred.locked", 0700) == 0); fd = open("/tmp/t_cred.locked/inside", O_CREAT | O_WRONLY, 0644); close(fd);
    mkdir("/home", 0755); CK(mkdir("/home/user", 0755) == 0 && chown("/home/user", 1000, 1000) == 0);
    struct stat sb; CK(stat("/tmp", &sb) == 0 && (sb.st_mode & 07777) == 01777);
    CK(stat("/home/user", &sb) == 0 && sb.st_uid == 1000);
    pid = fork(); if (pid == 0) _exit(as_user());
    CK(waitpid(pid, &st, 0) == pid && WIFEXITED(st)); if (WEXITSTATUS(st)) { printf("user-side checks failed: %d\n", WEXITSTATUS(st)); fails++; }
    CK(getuid() == 0);                                            /* the parent is unaffected */
    unlink("/tmp/t_cred.secret"); unlink("/tmp/t_cred.public"); unlink("/tmp/t_cred.locked/inside"); rmdir("/tmp/t_cred.locked"); rmdir("/home/user");

    /* --- job control --- */
    int hb[2], in[2]; CK(pipe(hb) == 0 && pipe(in) == 0);
    pid = fork();
    if (pid == 0) {                                               /* child: blocked in read(), echoes what it gets */
        char c; close(in[1]);
        while (read(in[0], &c, 1) == 1) if (write(hb[1], &c, 1) != 1) _exit(3);
        _exit(errno == EINTR ? 9 : 0);                            /* 9 = a stop/continue leaked out as EINTR */
    }
    close(in[0]); nap(50);
    CK(kill(pid, SIGTSTP) == 0);
    CK(waitpid(pid, &st, WUNTRACED) == pid && WIFSTOPPED(st) && WSTOPSIG(st) == SIGTSTP);
    CK(waitpid(pid, &st, WNOHANG | WUNTRACED) == 0);              /* reported once */
    CK(write(in[1], "a", 1) == 1); nap(80);
    fcntl(hb[0], F_SETFL, O_NONBLOCK); char c = 0;
    CK(read(hb[0], &c, 1) == -1 && errno == EAGAIN);              /* stopped: no echo */
    CK(kill(pid, SIGCONT) == 0);
    CK(waitpid(pid, &st, WCONTINUED) == pid && WIFCONTINUED(st));
    fcntl(hb[0], F_SETFL, 0);
    CK(read(hb[0], &c, 1) == 1 && c == 'a');                      /* resumed, read() restarted */
    CK(kill(pid, SIGSTOP) == 0 && waitpid(pid, &st, WUNTRACED) == pid && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
    CK(kill(pid, SIGCONT) == 0); nap(30);
    CK(write(in[1], "b", 1) == 1 && read(hb[0], &c, 1) == 1 && c == 'b');
    CK(kill(pid, SIGSTOP) == 0 && waitpid(pid, &st, WUNTRACED) == pid);
    CK(kill(pid, SIGKILL) == 0 && waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);  /* kill while stopped */
    /* clean exit after stop/cont: must not see EINTR */
    int in2[2]; CK(pipe(in2) == 0); pid = fork();
    if (pid == 0) { char d; close(in2[1]); ssize_t n = read(in2[0], &d, 1); _exit(n == 0 ? 0 : n < 0 && errno == EINTR ? 9 : 5); }
    close(in2[0]); nap(50); kill(pid, SIGSTOP); waitpid(pid, &st, WUNTRACED); kill(pid, SIGCONT); nap(50); close(in2[1]);
    CK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* --- utimensat / touch --- */
    CK(utimensat(AT_FDCWD, "/tmp/t_cred.nosuch", NULL, 0) == -1 && errno == ENOENT);
    fd = open("/tmp/t_cred.time", O_CREAT | O_WRONLY, 0644); close(fd);
    struct timespec ts[2] = { { 1000000000, 0 }, { 1234567890, 0 } };
    CK(utimensat(AT_FDCWD, "/tmp/t_cred.time", ts, 0) == 0 && stat("/tmp/t_cred.time", &sb) == 0 && sb.st_mtime == 1234567890);
    CK(utimensat(AT_FDCWD, "/tmp/t_cred.time", NULL, 0) == 0 && stat("/tmp/t_cred.time", &sb) == 0 && sb.st_mtime > 1700000000);
    unlink("/tmp/t_cred.time");

    /* --- sendfile must not accept a pipe/terminal as its source --- */
    int p[2]; CK(pipe(p) == 0); CK(write(p[1], "zz", 2) == 2);
    CK(sendfile(1, p[0], NULL, 2) == -1 && errno == EINVAL);
    printf(fails ? "t_cred: %d check(s) failed\n" : "t_cred: ok\n", fails);
    return fails != 0;
}
