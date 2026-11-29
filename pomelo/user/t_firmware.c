/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Boot-method check: prints /proc/firmware and /proc/cmdline; exits 0 when the
 * kernel was started through UEFI and reported the facts the loader collected.
 * Not part of the default test run (it only makes sense on a UEFI boot):
 * tools/uefi-test.py starts it with init=/bin/t_firmware. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int slurp(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("t_firmware: cannot open %s\n", path); return -1; }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return (int)n;
}

int main(void)
{
    static char fw[8192], cmd[512];
    if (slurp("/proc/firmware", fw, sizeof fw) < 0 || slurp("/proc/cmdline", cmd, sizeof cmd) < 0) return 1;
    printf("--- /proc/cmdline\n%s--- /proc/firmware\n%s---\n", cmd, fw);
    static const char *need[6] = { "boot: UEFI", "firmware: ", "SecureBoot: ", "memory map: ", "Conventional", "framebuffer: " };
    /* fwtest.bios: started by the legacy BIOS loader (boot/bios/, tools/bios-test.py). */
    static const char *need_bios[] = { "boot: BIOS (legacy)", "loader: ", "acpi: revision", "memory map: ", "Conventional", "framebuffer: " };
    int bad = 0, bios = strstr(cmd, "fwtest.bios") != NULL;
    if (bios) memcpy(need, need_bios, sizeof need);
    /* fwtest.nofb: a machine without any display: no GOP, so no framebuffer line. */
    unsigned count = sizeof need / sizeof *need - (strstr(cmd, "fwtest.nofb") != NULL);
    for (unsigned i = 0; i < count; i++)
        if (!strstr(fw, need[i])) { printf("t_firmware: FAIL: missing \"%s\"\n", need[i]); bad++; }
    if (!bad) printf("t_firmware: ok\n");
    /* Leave the screen up for a moment: the test harness takes a screendump. */
    if (strstr(cmd, "fwtest.hold")) sleep(4);
    return bad != 0;
}
