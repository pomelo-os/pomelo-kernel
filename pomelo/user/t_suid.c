/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Set-uid / set-gid execution (execve(2)), what `sudo` and `su` rest on.
 *
 * The program copies itself to /tmp, gives the copy to uid 1234 / gid 5678 with the set-uid and set-gid bits and runs it as an ordinary
 * user (uid 1000): the copy must run with effective ids 1234 / 5678 (saved ids too, real ids unchanged), AT_SECURE set and not dumpable.
 * Not honoured: no_new_privs, a script with the bit, a nosuid mount, a set-gid file without group execute, a plain file.  chown and a
 * write open take the bits away; a chmod by a user outside the file's group cannot set set-gid.  Needs root (it drops privileges in a
 * child); prints a notice and succeeds otherwise.
 */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <grp.h>
#include <sys/auxv.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>

#define HELPER "/tmp/t_suid_helper"
#define SCRIPT "/tmp/t_suid_script"

/* Child mode: report the ids as the exit status: bit0 euid==1234, bit1 egid==5678, bit2 suid==1234, bit3 sgid==5678, bit4 ruid==1000,
 * bit5 AT_SECURE, bit6 not dumpable. */
static int report(void)
{
    uid_t r, e, s;
    gid_t rg, eg, sg;
    getresuid(&r, &e, &s);
    getresgid(&rg, &eg, &sg);
    return (e == 1234) | (eg == 5678) << 1 | (s == 1234) << 2 | (sg == 5678) << 3 | (r == 1000) << 4 | (getauxval(AT_SECURE) != 0) << 5 |
           (prctl(PR_GET_DUMPABLE) == 0) << 6;
}

static int copy_self(const char *dst)
{
    int in = open("/proc/self/exe", O_RDONLY), out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (in < 0 || out < 0) return -1;
    char buf[8192];
    ssize_t n;
    while ((n = read(in, buf, sizeof buf)) > 0)
        if (write(out, buf, n) != n) return -1;
    close(in);
    close(out);
    return 0;
}

/* Run `path child` as uid 1000 (optionally with no_new_privs) and return its exit status. */
static int run_as_user(const char *path, int nnp)
{
    pid_t p = fork();
    if (p == 0) {
        if (setgroups(0, NULL) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(100);
        if (nnp && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) _exit(101);
        execl(path, path, "child", (char *)NULL);
        _exit(102);
    }
    int st = wait_for(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static mode_t mode_of(const char *p)
{
    struct stat st;
    return stat(p, &st) ? 0xffff : st.st_mode & 07777;
}

#define ALL (0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40)

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[argc - 1], "child")) return report();   /* a script run: argv = interpreter script child */
    TEST_INIT("t_suid");
    if (geteuid() != 0) {
        printf("t_suid: not root, skipped\n");
        return 0;
    }
    REQUIRE(copy_self(HELPER) == 0);

    /* plain file: nothing changes, AT_SECURE clear */
    CHECK(run_as_user(HELPER, 0) == 0x10);

    /* set-uid only: euid and suid are the owner's, the group stays the user's, secure exec */
    CHECK(chown(HELPER, 1234, 5678) == 0);
    CHECK(chmod(HELPER, 04755) == 0);
    CHECK(mode_of(HELPER) == 04755);
    CHECK(run_as_user(HELPER, 0) == (0x01 | 0x04 | 0x10 | 0x20 | 0x40));
    /* no_new_privs: the bit is ignored */
    CHECK(run_as_user(HELPER, 1) == 0x10);

    /* set-gid with group execute: egid and sgid */
    CHECK(chmod(HELPER, 02755) == 0);
    CHECK(run_as_user(HELPER, 0) == (0x02 | 0x08 | 0x10 | 0x20 | 0x40));
    /* set-gid without group execute (the mandatory-locking marker on Linux): ignored */
    CHECK(chmod(HELPER, 02745) == 0);
    CHECK(run_as_user(HELPER, 0) == 0x10);
    /* both */
    CHECK(chmod(HELPER, 06755) == 0);
    CHECK(run_as_user(HELPER, 0) == ALL);

    /* a script with the bits: ignored (its interpreter, a plain copy of this program, runs as the user) */
    {
        CHECK(chmod(HELPER, 0755) == 0);
        int fd = open(SCRIPT, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        REQUIRE(fd >= 0);
        const char *l = "#!" HELPER "\n";
        CHECK(write(fd, l, strlen(l)) == (ssize_t)strlen(l));
        close(fd);
        CHECK(chown(SCRIPT, 1234, 5678) == 0);
        CHECK(chmod(SCRIPT, 06755) == 0);
        CHECK(run_as_user(SCRIPT, 0) == 0x10);
        unlink(SCRIPT);
        CHECK(chmod(HELPER, 06755) == 0);
    }

    /* a nosuid mount: the bits are ignored (when a tmpfs can be mounted) */
    if (mkdir("/tmp/t_suid_ns", 0755) == 0 || errno == EEXIST) {
        if (mount("tmpfs", "/tmp/t_suid_ns", "tmpfs", MS_NOSUID, "size=1m") == 0) {
            CHECK(copy_self("/tmp/t_suid_ns/h") == 0);
            CHECK(chown("/tmp/t_suid_ns/h", 1234, 5678) == 0);
            CHECK(chmod("/tmp/t_suid_ns/h", 06755) == 0);
            CHECK(run_as_user("/tmp/t_suid_ns/h", 0) == 0x10);
            umount("/tmp/t_suid_ns");
        } else
            printf("t_suid: no tmpfs mount, nosuid check skipped\n");
        rmdir("/tmp/t_suid_ns");
    }

    /* chown takes the bits away, a write open too, reading keeps them */
    CHECK(chmod(HELPER, 06755) == 0);
    CHECK(chown(HELPER, 0, 0) == 0);
    CHECK(mode_of(HELPER) == 0755);
    CHECK(chmod(HELPER, 04755) == 0);
    int fd = open(HELPER, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    close(fd);
    CHECK(mode_of(HELPER) == 0755);
    CHECK(chmod(HELPER, 06755) == 0);
    fd = open(HELPER, O_RDONLY);
    close(fd);
    CHECK(mode_of(HELPER) == 06755);

    /* chmod by a user outside the file's group cannot set set-gid (the owner may set set-uid) */
    {
        CHECK(chown(HELPER, 1000, 5678) == 0);
        CHECK(chmod(HELPER, 0755) == 0);
        pid_t p = fork();
        if (p == 0) {
            if (setgroups(0, NULL) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(100);
            if (chmod(HELPER, 06755)) _exit(101);
            _exit(mode_of(HELPER) == 04755 ? 0 : 102);
        }
        CHECK(wait_for(p) == 0);
    }
    /* faccessat(AT_EACCESS) uses the effective ids, access() the real ones (sudoedit's "is this directory writable by the invoking user?") */
    {
        CHECK(chown(HELPER, 0, 0) == 0);
        CHECK(chmod(HELPER, 0755) == 0);
        pid_t p = fork();
        if (p == 0) {
            if (setresuid(0, 1000, 0)) _exit(100);                     /* real root, effective 1000 */
            if (access(HELPER, W_OK) != 0) _exit(101);                 /* real ids: root may write */
            if (faccessat(AT_FDCWD, HELPER, W_OK, AT_EACCESS) == 0) _exit(102);   /* effective ids: uid 1000 may not */
            if (errno != EACCES) _exit(103);
            if (faccessat(AT_FDCWD, HELPER, X_OK, AT_EACCESS) != 0) _exit(104);
            _exit(0);
        }
        CHECK(wait_for(p) == 0);
    }
    unlink(HELPER);
    TEST_DONE();
}
