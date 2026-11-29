/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Run a list of commands from a disk and print what each did, so the same list run on a
 * host with the same binaries gives the reference answer.
 *
 *   Kernel command line: cmds.disk=/dev/vda   (default: first of /dev/vda, /dev/nvme0n1, /dev/sda)
 *
 * The disk is an ext4 image with the packages under /usr and a work tree under /work; the list is
 * /cmds.txt: one command per line, words separated by single spaces (no quoting, no shell).
 * Each command runs with cwd /work, a fixed environment, stdin from /dev/null.  Output per command:
 *   CMD <n> exit=<status> len=<bytes> fnv=<hash of stdout+stderr>  <command line>
 * tools/pkg-cmd-test.py compares those lines with the host run.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT "/mnt/os"

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

/* does the ELF file have a PT_INTERP (dynamically linked)?  Static programs must not go through the loader. */
static int has_interp(const char *path)
{
    unsigned char eh[64];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    int r = 0;
    if (read(fd, eh, sizeof eh) == (ssize_t)sizeof eh && eh[0] == 0x7f && eh[1] == 'E' && eh[4] == 2) {
        uint64_t phoff = *(uint64_t *)(eh + 32);
        unsigned phentsize = *(uint16_t *)(eh + 54), phnum = *(uint16_t *)(eh + 56);
        for (unsigned i = 0; i < phnum && !r; i++) {
            unsigned char ph[56];
            if (pread(fd, ph, sizeof ph, (off_t)(phoff + (uint64_t)i * phentsize)) != (ssize_t)sizeof ph) break;
            if (*(uint32_t *)ph == 3) r = 1;       /* PT_INTERP */
        }
    }
    close(fd);
    return r;
}

int main(void)
{
    static const char *cands[] = {"/dev/vda", "/dev/nvme0n1", "/dev/sda"};
    const char *disk = NULL;
    for (unsigned i = 0; i < 3 && !disk; i++)
        if (access(cands[i], F_OK) == 0) disk = cands[i];
    if (!disk) { printf("t_cmds: no disk\n"); return 1; }
    mkdir("/mnt", 0755);
    mkdir(ROOT, 0755);
    if (mount(disk, ROOT, "ext4", 0, "")) { printf("t_cmds: mount %s: %s\n", disk, strerror(errno)); return 1; }
    FILE *f = fopen(ROOT "/cmds.txt", "r");
    if (!f) { printf("t_cmds: no cmds.txt\n"); return 1; }
    char line[1024];
    int n = 0, bad = 0;
    char *envp[] = {"PATH=" ROOT "/usr/bin:" ROOT "/bin:" ROOT "/usr/sbin:" ROOT "/sbin", "LC_ALL=C", "TZ=UTC", "HOME=" ROOT "/work", NULL};
    int show = 0;
    {
        char cl[1024] = "";
        FILE *c = fopen("/proc/cmdline", "r");
        if (c) { if (!fgets(cl, sizeof cl, c)) cl[0] = 0; fclose(c); }
        show = strstr(cl, "cmds.show") != NULL;
    }
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (!line[0] || line[0] == '#') continue;
        char copy[1024], *argv[64];
        strcpy(copy, line);
        int argc = 0;
        for (char *w = strtok(copy, " "); w && argc < 63; w = strtok(NULL, " ")) argv[argc++] = w;
        argv[argc] = NULL;
        char path[256];
        if (strchr(argv[0], '/')) {
            snprintf(path, sizeof path, "%s", argv[0]);
        } else {
            static const char *dirs[] = {ROOT "/usr/bin/", ROOT "/bin/", ROOT "/usr/sbin/", ROOT "/sbin/"};
            snprintf(path, sizeof path, "%s%s", dirs[0], argv[0]);
            for (unsigned d = 0; d < 4; d++) {
                snprintf(path, sizeof path, "%s%s", dirs[d], argv[0]);
                if (access(path, X_OK) == 0) break;
            }
        }
        int pfd[2];
        if (pipe(pfd)) { perror("pipe"); return 1; }
        pid_t p = fork();
        if (p == 0) {
            close(pfd[0]);
            dup2(pfd[1], 1);
            dup2(pfd[1], 2);
            close(pfd[1]);
            int nul = open("/dev/null", O_RDONLY);
            dup2(nul, 0);
            if (chdir(ROOT "/work")) _exit(126);
            /* dynamically linked packages: the disk holds our glibc; run through its loader so the test needs no / layout */
            if (access(ROOT "/usr/lib/ld-linux-x86-64.so.2", X_OK) == 0 && has_interp(path)) {
                char *dargv[72];
                int k = 0;
                dargv[k++] = ROOT "/usr/lib/ld-linux-x86-64.so.2";
                dargv[k++] = "--argv0";
                dargv[k++] = argv[0];
                dargv[k++] = "--library-path";
                dargv[k++] = ROOT "/usr/lib";
                dargv[k++] = path;
                for (int a = 1; a < argc && k < 70; a++) dargv[k++] = argv[a];
                dargv[k] = NULL;
                execve(dargv[0], dargv, envp);
                _exit(127);
            }
            execve(path, argv, envp);
            _exit(127);
        }
        close(pfd[1]);
        uint64_t h = 0xcbf29ce484222325ULL;
        size_t len = 0;
        unsigned char buf[4096];
        char shown[2048];
        size_t nshown = 0;
        ssize_t r;
        while ((r = read(pfd[0], buf, sizeof buf)) > 0) {
            h = fnv(h, buf, (size_t)r);
            len += (size_t)r;
            if (show && nshown < sizeof shown - 1) {
                size_t k = (size_t)r < sizeof shown - 1 - nshown ? (size_t)r : sizeof shown - 1 - nshown;
                memcpy(shown + nshown, buf, k);
                nshown += k;
            }
        }
        shown[nshown] = 0;
        close(pfd[0]);
        int st = 0;
        waitpid(p, &st, 0);
        int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
        if (code == 127 || code == 126) bad++;
        printf("CMD %d exit=%d len=%zu fnv=%016llx  %s\n", ++n, code, len, (unsigned long long)h, line);
        if (show && nshown) {
            for (char *l = strtok(shown, "\n"); l; l = strtok(NULL, "\n")) printf("  | %s\n", l);
        }
    }
    fclose(f);
    umount2(ROOT, 0);
    printf("t_cmds: ran %d commands, %d could not start\n", n, bad);
    return bad ? 1 : 0;
}
