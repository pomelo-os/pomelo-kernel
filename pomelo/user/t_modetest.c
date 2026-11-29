/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Runs the unmodified libdrm `modetest` against /dev/dri/card0: first the
 * resource listing, then a mode set (it paints its test pattern), then the
 * vsynced page-flip test through the atomic API.  The host takes screendumps
 * at the GPU-SHOT lines.  Runs as PID 1 (init=/bin/t_modetest). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t spawn(char *const argv[], int *in_fd, int *out_fd)
{
    int in[2], out[2];
    if (pipe(in) || pipe(out))
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        dup2(out[1], 2);
        close(in[1]);
        close(out[0]);
        execv("/bin/modetest", argv);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    *in_fd = in[1];
    *out_fd = out[0];
    return pid;
}

static int pump(int fd, const char *prefix, int echo)
{
    char buf[512];
    int total = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf - 1)) > 0) {
        buf[n] = 0;
        total += n;
        if (echo)
            printf("%s%s", prefix, buf);
    }
    return total;
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    int in, out;
    char *list[] = {"modetest", "-D", "pci:0000:00:01.0", NULL};
    pid_t p = spawn(list, &in, &out);
    pump(out, "", 1);
    int st;
    waitpid(p, &st, 0);
    printf("modetest: listing exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);

    /* The mode set: connector 110 on CRTC 40, first (preferred) mode. */
    char *set[] = {"modetest", "-D", "pci:0000:00:01.0", "-s", "110@40:#0", NULL};
    p = spawn(set, &in, &out);
    sleep(2);
    printf("GPU-SHOT modetest-set\n");
    char line[16];
    if (!fgets(line, sizeof line, stdin))
        sleep(1);
    (void)!write(in, "\n", 1);
    pump(out, "modetest| ", 1);
    waitpid(p, &st, 0);
    printf("modetest: set exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        printf("modetest: set mode ok\n");

    /* Atomic mode set + page flipping with vblank events. */
    char *flip[] = {"modetest", "-D", "pci:0000:00:01.0", "-a", "-s", "110@40:#0", "-v", NULL};
    p = spawn(flip, &in, &out);
    sleep(3);
    printf("GPU-SHOT modetest-flip\n");
    if (!fgets(line, sizeof line, stdin))
        sleep(1);
    (void)!write(in, "\n", 1);
    pump(out, "modetest| ", 1);
    waitpid(p, &st, 0);
    printf("modetest: flip exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        printf("modetest: flip test ok\n");
    return 0;
}
