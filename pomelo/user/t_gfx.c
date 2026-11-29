/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Runs a shell script from the graphics disk as PID 1 (init=/bin/t_gfx gfx=<script>),
 * with the environment a desktop session expects.  The script prints
 * "GPU-SHOT <tag>" lines and reads one line from stdin after each: the host
 * harness (tools/gpu-test.py) takes a screendump there.  Exit status is the
 * script's, so QEMU's exit code tells whether it worked. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* /sys and the udev database come from the kernel and pomelo-udevd: coldplug runs to completion
 * (it triggers every device's uevent and writes /run/udev/data), then the daemon stays behind to
 * handle hot-plug and to re-broadcast events for libudev monitors. */
static void start_udev(void)
{
    mkdir("/run", 0755);
    pid_t pid = fork();
    if (pid == 0) {
        execl("/bin/pomelo-udevd", "pomelo-udevd", (char *)0);
        printf("t_gfx: cannot run /bin/pomelo-udevd\n");
        _exit(127);
    }
    int st = 0;
    if (pid > 0 && waitpid(pid, &st, 0) == pid && (!WIFEXITED(st) || WEXITSTATUS(st) != 0))
        printf("t_gfx: pomelo-udevd failed (status %d)\n", st);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *p = strstr(cmdline, "gfx=");
    if (!p) {
        printf("t_gfx: no gfx=<script> on the command line\n");
        return 2;
    }
    p += 4;
    char *e = p;
    while (*e && *e != ' ' && *e != '\n')
        e++;
    *e = 0;
    start_udev();
    mkdir("/run", 0755);
    mkdir("/run/user", 0755);
    mkdir("/run/user/0", 0700);
    mkdir("/tmp", 01777);
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1);
    setenv("HOME", "/root", 1);
    setenv("XDG_RUNTIME_DIR", "/run/user/0", 1);
    pid_t pid = fork();
    if (pid == 0) {
        execl("/bin/sh", "sh", p, (char *)0);
        printf("t_gfx: cannot run /bin/sh %s\n", p);
        _exit(127);
    }
    int st = 0;
    for (;;) {
        pid_t w = wait(&st);
        if (w == pid)
            break;
        if (w < 0)
            return 3;
    }
    /* Whatever the script left running dies and is reaped, so the kernel's
     * shutdown leak check sees only real leaks (zombies are not freed at exit). */
    kill(-1, SIGKILL);
    while (wait(NULL) > 0 || errno == EINTR)
        ;
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    printf("t_gfx: %s exit %d\n", p, rc);
    return rc;
}
