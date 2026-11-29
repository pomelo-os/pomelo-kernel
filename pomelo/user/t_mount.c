/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* mount(2) / umount2(2): several file systems in one tree.
 *
 * Covers tmpfs and (when a second disk is attached, see `make test-disk`) a
 * read-only ext2 disk: separate device numbers, EXDEV across mounts, busy
 * detection (open files, working directories, nested mounts), read-only and
 * noexec mounts, remount, /proc/mounts, statfs, and that only root may mount.
 * Needs root; prints a notice and succeeds when run as an ordinary user.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test.h"

#define NAME "t_mount"
#define MP "/mnt/t_mount"

static int slurp(const char *path, char *buf, size_t size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t total = 0, n;
    while ((n = read(fd, buf + total, size - 1 - (size_t)total)) > 0)
        total += n;
    close(fd);
    buf[total] = 0;
    return (int)total;
}

static int write_file(const char *path, const void *data, size_t len, mode_t mode)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0)
        return -1;
    int ok = write(fd, data, len) == (ssize_t)len;
    close(fd);
    return ok ? 0 : -1;
}

static int mounted(const char *target)
{
    char buf[4096], key[256];
    snprintf(key, sizeof key, " %s ", target);
    return slurp("/proc/mounts", buf, sizeof buf) > 0 && strstr(buf, key) != NULL;
}

static void test_tmpfs(void)
{
    struct stat root, mp, st;
    char buf[4096];

    CHECK(stat("/", &root) == 0);
    CHECK(mount("none", MP, "tmpfs", 0, "mode=0750") == 0);
    CHECK(stat(MP, &mp) == 0 && mp.st_dev != root.st_dev);
    CHECK((mp.st_mode & 07777) == 0750);
    CHECK(mounted(MP));
    CHECK(mount("none", MP, "tmpfs", 0, NULL) == -1 && errno == EBUSY);
    CHECK(mount("none", MP "/nosuch", "tmpfs", 0, NULL) == -1 && errno == ENOENT);
    CHECK(mount("none", MP, "nosuchfs", 0, NULL) == -1);
    CHECK(mount("/dev/nosuch", MP "x", "ext4", 0, NULL) == -1);

    /* A working file system of its own. */
    CHECK(write_file(MP "/a", "hello", 5, 0644) == 0);
    CHECK(slurp(MP "/a", buf, sizeof buf) == 5 && !strcmp(buf, "hello"));
    CHECK(mkdir(MP "/d", 0755) == 0 && symlink("a", MP "/d/l") == 0);
    CHECK(stat(MP "/d", &st) == 0 && st.st_dev == mp.st_dev);
    CHECK(stat(MP "/a", &st) == 0 && st.st_dev == mp.st_dev && st.st_size == 5);
    CHECK(slurp(MP "/d/../a", buf, sizeof buf) == 5);            /* .. inside the mount */
    CHECK(stat(MP "/..", &st) == 0 && st.st_dev == root.st_dev);    /* .. out of it */
    struct statfs sf;
    CHECK(statfs(MP, &sf) == 0 && sf.f_bsize > 0 && sf.f_blocks > 0);

    /* Hard links and renames stop at the mount boundary. */
    CHECK(write_file("/tmp/t_mount.x", "x", 1, 0644) == 0);
    CHECK(rename("/tmp/t_mount.x", MP "/x") == -1 && errno == EXDEV);
    CHECK(link("/tmp/t_mount.x", MP "/y") == -1 && errno == EXDEV);
    CHECK(link(MP "/a", MP "/a2") == 0 && rename(MP "/a2", MP "/d/a3") == 0);
    CHECK(unlink("/tmp/t_mount.x") == 0);

    /* "mv" across file systems: copy_file_range (no user-space bounce), then unlink. */
    {
        char src[16384], dst[16384];
        int in = open("/bin/hello_raw", O_RDONLY), out = open(MP "/moved", O_CREAT | O_WRONLY, 0755);
        REQUIRE(in >= 0 && out >= 0);
        struct stat is;
        CHECK(fstat(in, &is) == 0);
        ssize_t copied = 0, n;
        while ((n = copy_file_range(in, NULL, out, NULL, 1 << 20, 0)) > 0)
            copied += n;
        CHECK(n == 0 && copied == is.st_size);
        close(in);
        close(out);
        int a = open("/bin/hello_raw", O_RDONLY), b = open(MP "/moved", O_RDONLY);
        ssize_t na = read(a, src, sizeof src), nb = read(b, dst, sizeof dst);
        CHECK(na == nb && na == copied && !memcmp(src, dst, (size_t)na));
        close(a);
        close(b);
        /* explicit offsets: copy bytes 8..40 of the source to offset 100 of the target */
        in = open("/bin/hello_raw", O_RDONLY);
        out = open(MP "/moved", O_RDWR);
        off_t off_in = 8, off_out = 100;
        CHECK(copy_file_range(in, &off_in, out, &off_out, 32, 0) == 32 && off_in == 40 && off_out == 132);
        char piece[32];
        CHECK(pread(out, piece, 32, 100) == 32 && !memcmp(piece, src + 8, 32));
        CHECK(lseek(in, 0, SEEK_CUR) == 0);                      /* positions untouched with explicit offsets */
        off_in = 0; off_out = 10;                                /* same file, overlapping ranges */
        CHECK(copy_file_range(out, &off_in, out, &off_out, 64, 0) == -1 && errno == EINVAL);
        CHECK(copy_file_range(in, NULL, out, NULL, 10, 1) == -1 && errno == EINVAL);   /* flags must be 0 */
        close(in);
        close(out);
        CHECK(unlink(MP "/moved") == 0);
    }

    /* Busy: an open file, a working directory, a program mapped from it. */
    int fd = open(MP "/a", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(umount2(MP, 0) == -1 && errno == EBUSY);
    close(fd);
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) != NULL && chdir(MP "/d") == 0);
    CHECK(umount2(MP, 0) == -1 && errno == EBUSY);
    CHECK(chdir(cwd) == 0);
    CHECK(rmdir(MP) == -1 && errno == EBUSY);                       /* a mount point cannot be removed */

    /* Only root may (un)mount. */
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int bad = 0;
        if (setgid(1000) || setuid(1000))
            _exit(100);
        bad += !(mount("none", MP "/d", "tmpfs", 0, NULL) == -1 && errno == EPERM);
        bad += !(umount2(MP, 0) == -1 && errno == EPERM);
        _exit(bad);
    }
    CHECK_CHILD_EXIT(pid, 0);

    CHECK(umount2(MP, 0) == 0);
    CHECK(!mounted(MP));
    CHECK(stat(MP, &st) == 0 && st.st_dev == root.st_dev);           /* the empty directory is back */
    CHECK(access(MP "/a", F_OK) == -1 && errno == ENOENT);
    CHECK(umount2(MP, 0) == -1 && errno == EINVAL);                  /* not a mount point any more */

    /* Contents are gone with the file system: a fresh mount is empty. */
    CHECK(mount("none", MP, "tmpfs", 0, NULL) == 0 && access(MP "/a", F_OK) == -1);
    CHECK(umount2(MP, 0) == 0);
}

static void test_nested_and_readonly(void)
{
    char buf[256];
    CHECK(mount("none", MP, "tmpfs", 0, NULL) == 0);
    CHECK(mkdir(MP "/sub", 0755) == 0 && mount("none", MP "/sub", "tmpfs", 0, NULL) == 0);
    CHECK(write_file(MP "/sub/f", "n", 1, 0644) == 0);
    CHECK(umount2(MP, 0) == -1 && errno == EBUSY);                  /* something is mounted below */
    CHECK(umount2(MP "/sub", 0) == 0 && umount2(MP, 0) == 0);

    /* Read-only from the start. */
    CHECK(mount("none", MP, "tmpfs", MS_RDONLY, NULL) == 0);
    CHECK(mkdir(MP "/d", 0755) == -1 && errno == EROFS);
    CHECK(open(MP "/f", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
    CHECK(slurp("/proc/mounts", buf, sizeof buf) > 0 && strstr(buf, " " MP " tmpfs ro") != NULL);
    CHECK(umount2(MP, 0) == 0);

    /* Remount read-only and back. */
    CHECK(mount("none", MP, "tmpfs", 0, NULL) == 0 && write_file(MP "/f", "1", 1, 0644) == 0);
    int held = open(MP "/f", O_WRONLY);
    CHECK(held >= 0);
    CHECK(mount(NULL, MP, NULL, MS_REMOUNT | MS_RDONLY, NULL) == 0);
    CHECK(open(MP "/f", O_WRONLY) == -1 && errno == EROFS);
    CHECK(unlink(MP "/f") == -1 && errno == EROFS);
    CHECK(write(held, "2", 1) == -1 && errno == EROFS);              /* already-open descriptors too */
    close(held);
    CHECK(slurp("/proc/mounts", buf, sizeof buf) > 0 && strstr(buf, " " MP " tmpfs ro") != NULL);
    CHECK(mount(NULL, MP, NULL, MS_REMOUNT, NULL) == 0);
    CHECK(write_file(MP "/f", "3", 1, 0644) == 0);
    CHECK(umount2(MP, 0) == 0);
}

static void test_noexec(void)
{
    char image[16384];
    int fd = open("/bin/hello_raw", O_RDONLY);
    REQUIRE(fd >= 0);
    int n = (int)read(fd, image, sizeof image);
    close(fd);
    REQUIRE(n > 100);

    for (int noexec = 0; noexec < 2; noexec++) {
        CHECK(mount("none", MP, "tmpfs", noexec ? MS_NOEXEC : 0, NULL) == 0);
        CHECK(write_file(MP "/prog", image, (size_t)n, 0755) == 0);
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            int out = open("/dev/null", O_WRONLY);
            dup2(out, 1);
            execl(MP "/prog", "prog", (char *)NULL);
            _exit(errno == EACCES ? 77 : 78);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
        CHECK(WEXITSTATUS(status) == (noexec ? 77 : 0));
        CHECK(umount2(MP, 0) == 0);
    }
}

/* A second disk with an ext2 file system: its contents appear under /mnt. */
static void test_disk(void)
{
    const char *disk = "/dev/vdb";
    struct stat root, mp, a, b;
    char x[8192], y[8192];

    if (access(disk, F_OK) != 0) {
        printf(NAME ": no second disk, skipping the ext2 part\n");
        return;
    }
    CHECK(stat("/", &root) == 0);
    CHECK(stat(disk, &a) == 0 && S_ISBLK(a.st_mode));
    /* /dev/vda is already part of the root file system. */
    CHECK(mount("/dev/vda", MP, "ext2", MS_RDONLY, NULL) == -1 && errno == EBUSY);
    CHECK(mount("/dev/null", MP, "ext2", MS_RDONLY, NULL) == -1);     /* not a block device */
    CHECK(mount(disk, MP, "ext2", MS_RDONLY, NULL) == 0);
    CHECK(stat(MP, &mp) == 0 && mp.st_dev != root.st_dev);
    CHECK(mount(disk, MP "/disktest", "ext2", MS_RDONLY, NULL) == -1);  /* in use already */
    CHECK(mounted(MP));
    /* The same generator made both images (with different block sizes): a
     * file whose contents do not depend on the block size reads identically. */
    {
        int fa = open("/disktest/big.bin", O_RDONLY), fb = open(MP "/disktest/big.bin", O_RDONLY);
        CHECK(fa >= 0 && fb >= 0);
        int same = 1;
        for (off_t off = 0; off < 6291456 && same; off += 1 << 20) {
            ssize_t na = pread(fa, x, sizeof x, off), nb = pread(fb, y, sizeof y, off);
            same = na == (ssize_t)sizeof x && nb == na && !memcmp(x, y, (size_t)na);
        }
        CHECK(same);
        close(fa);
        close(fb);
    }
    CHECK(stat(MP "/disktest/big.bin", &b) == 0 && b.st_dev == mp.st_dev);
    CHECK(mkdir(MP "/new", 0755) == -1 && errno == EROFS);
    CHECK(open(MP "/disktest/big.bin", O_WRONLY) == -1 && errno == EROFS);
    int fd = open(MP "/disktest/big.bin", O_RDONLY);
    CHECK(fd >= 0 && umount2(MP, 0) == -1 && errno == EBUSY);
    close(fd);
    CHECK(umount2(MP, 0) == 0);
    CHECK(access(MP "/disktest", F_OK) == -1);
    /* It can be mounted again (and elsewhere) afterwards. */
    CHECK(mount(disk, MP, "ext2", MS_RDONLY, NULL) == 0 && umount2(MP, 0) == 0);

    /* Raw access to the device node. */
    unsigned char sb[2];
    fd = open(disk, O_RDONLY);
    CHECK(fd >= 0 && pread(fd, sb, 2, 1024 + 56) == 2 && sb[0] == 0x53 && sb[1] == 0xEF);   /* ext2 magic */
    close(fd);
}

int main(void)
{
    TEST_INIT(NAME);
    if (getuid() != 0) {
        printf(NAME ": not root, nothing tested\n");
        return 0;
    }
    mkdir("/mnt", 0755);
    REQUIRE(mkdir(MP, 0755) == 0 || errno == EEXIST);
    test_tmpfs();
    test_nested_and_readonly();
    test_noexec();
    test_disk();
    rmdir(MP);
    rmdir("/mnt");
    TEST_DONE();
}
