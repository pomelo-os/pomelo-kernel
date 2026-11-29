/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* mkfs.pomelofs inside Pomelo: format the blank scratch disk (/dev/vda), refuse a second
 * format without -f, force one, mount it, write, unmount, remount and read back.
 * Run by tools/mkfs-pfs-test.py; the host then checks the image with pomelofs-tool fsck. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test.h"

static int run(char *const argv[])
{
    pid_t p = fork();
    if (p == 0) { execv(argv[0], argv); _exit(127); }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(void)
{
    TEST_INIT("t_mkfs");
    const char *dev = access("/dev/vda", F_OK) == 0 ? "/dev/vda" : access("/dev/nvme0n1", F_OK) == 0 ? "/dev/nvme0n1" : "/dev/sda";
    mkdir("/mnt", 0755);
    mkdir("/mnt/pfs", 0755);
    REQUIRE(access("/bin/mkfs.pomelofs", X_OK) == 0);
    CHECK(mount(dev, "/mnt/pfs", "pomelofs", 0, "") != 0);               /* blank disk: not a file system yet */
    char *fmt[] = {"/bin/mkfs.pomelofs", "-L", "intest", (char *)dev, NULL};
    CHECK(run(fmt) == 0);
    CHECK(run(fmt) != 0);                                                  /* already holds a file system */
    char *force[] = {"/bin/mkfs.pomelofs", "-f", "-L", "again", (char *)dev, NULL};
    CHECK(run(force) == 0);
    REQUIRE(mount(dev, "/mnt/pfs", "pomelofs", 0, "") == 0);
    char *busy[] = {"/bin/mkfs.pomelofs", "-f", (char *)dev, NULL};
    CHECK(run(busy) != 0);                                                 /* mounted: refused even with -f */
    CHECK(mkdir("/mnt/pfs/dir", 0755) == 0);
    int fd = open("/mnt/pfs/dir/hello.txt", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "made by mkfs.pomelofs\n", 22) == 22);
    CHECK(fsync(fd) == 0);
    close(fd);
    CHECK(umount2("/mnt/pfs", 0) == 0);
    REQUIRE(mount(dev, "/mnt/pfs", "pomelofs", 0, "") == 0);
    char buf[64] = "";
    fd = open("/mnt/pfs/dir/hello.txt", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof buf - 1) == 22 && strcmp(buf, "made by mkfs.pomelofs\n") == 0);
    close(fd);
    CHECK(umount2("/mnt/pfs", 0) == 0);
    return t_failures ? 1 : (printf("t_mkfs: ok\n"), 0);
}
