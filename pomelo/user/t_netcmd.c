/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Runs busybox with the words after " -- " on the kernel command line, after
 * waiting for the network (DHCP).  '+' inside a word stands for a space.
 *   init=/bin/t_netcmd rootdisk=none -- sh -c wget+-q+-O+-+http://10.0.2.2:8000/f+|+sha256sum
 * Used by tools/net-test.py to exercise real programs (wget, nslookup, ping). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char cmdline[2048] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *args = strstr(cmdline, " -- ");
    if (!args) {
        printf("t_netcmd: no command after ' -- '\n");
        return 2;
    }
    args += 4;
    args[strcspn(args, "\n")] = 0;
    for (int i = 0; i < 200; i++) {
        FILE *f = fopen("/proc/net/route", "r");
        int lines = 0;
        char l[256];
        while (f && fgets(l, sizeof l, f))
            lines++;
        if (f)
            fclose(f);
        if (lines > 1)
            break;
        struct timespec t = { 0, 50000000 };
        nanosleep(&t, NULL);
    }
    char *argv[32] = { "busybox" };
    int argc = 1;
    for (char *w = strtok(args, " "); w && argc < 31; w = strtok(NULL, " ")) {
        for (char *c = w; *c; c++)
            if (*c == '+')
                *c = ' ';
        argv[argc++] = w;
    }
    argv[argc] = NULL;
    pid_t pid = fork();
    if (pid == 0) {
        execv("/bin/busybox", argv);
        printf("t_netcmd: exec failed\n");
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    printf("t_netcmd: command exited %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    return 0;
}
