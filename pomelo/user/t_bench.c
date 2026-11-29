/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Benchmark driver: mounts the scratch disk (/dev/vda, nvme0n1 or sda) as ext4 on
 * /mnt/e4 and runs bench_fs.c on it.  Used by tools/ext4-bench.py (fresh scratch image).
 * Prints "bench_fs:" and result lines; exit 0 = ran to the end. */
#define main bench_main
#include "bench_fs.c"
#undef main
#include <sys/mount.h>

/* Kernel command line options: bench.ram (control run on the in-memory fs), bench.mib=N. */
static int cmdline_has(const char *key, int *val)
{
    char buf[1024] = "";
    FILE *f = fopen("/proc/cmdline", "r");
    if (!f) return 0;
    if (!fgets(buf, sizeof buf, f)) buf[0] = 0;
    fclose(f);
    char *p = strstr(buf, key);
    if (!p) return 0;
    if (val && p[strlen(key)] == '=') *val = atoi(p + strlen(key) + 1);
    return 1;
}

int main(int argc, char **argv)
{
    static const char *cands[] = {"/dev/vda", "/dev/nvme0n1", "/dev/sda"};
    int mib = 16, ram = cmdline_has("bench.ram", NULL);
    cmdline_has("bench.mib", &mib);
    if (cmdline_has("bench.small", NULL))
        setenv("BENCH_ONLY", "small", 1);
    if (cmdline_has("bench.keep", NULL))
        setenv("BENCH_KEEP", "1", 1);
    int nfiles = 500;
    cmdline_has("bench.files", &nfiles);
    char nf[16];
    snprintf(nf, sizeof nf, "%d", nfiles);
    setenv("BENCH_FILES", nf, 1);
    char mibs[16];
    snprintf(mibs, sizeof mibs, "%d", mib);
    fprintf(stderr, "t_bench: mode=%s mib=%d\n", ram ? "ram" : "ext4", mib);
    mkdir("/mnt", 0755);
    mkdir("/mnt/e4", 0755);
    char *args[] = {argv[0], "/mnt/e4", mibs, NULL};
    if (ram)
        return bench_main(3, args);
    const char *disk = NULL;
    for (unsigned i = 0; i < 3; i++)
        if (access(cands[i], F_OK) == 0) { disk = cands[i]; break; }
    if (!disk) { fprintf(stderr, "t_bench: no disk\n"); return 1; }
    char fstype[16] = "ext4";
    {
        char buf[1024] = "";
        FILE *f = fopen("/proc/cmdline", "r");
        if (f) { if (!fgets(buf, sizeof buf, f)) buf[0] = 0; fclose(f); }
        char *p = strstr(buf, "bench.fs=");
        if (p) { p += 9; size_t n = strcspn(p, " \n"); if (n < sizeof fstype) { memcpy(fstype, p, n); fstype[n] = 0; } }
    }
    fprintf(stderr, "t_bench: fs=%s\n", fstype);
    if (mount(disk, "/mnt/e4", fstype, 0, "")) die("mount");
    int r = bench_main(3, args);
    if (umount2("/mnt/e4", 0)) die("umount");
    printf("t_bench: done\n");
    return r;
}
