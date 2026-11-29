/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* The syscall layer must reject hostile arguments with an error, not act on them. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/utsname.h>

#define KERNEL_TEXT ((void *)0xffffffff80100000UL)
#define DIRECT_MAP  ((void *)0xffff800000100000UL)
#define NONCANON    ((void *)0x0000800000000000UL)

static int failures;
#define EXPECT(what, cond) do { \
    int ok_ = (cond); \
    printf("  %-58s %s\n", what, ok_ ? "ok" : "FAILED"); \
    if (!ok_) failures++; } while (0)

int main(void)
{
    const size_t pg = 4096;
    unsigned char a[32], b[32];

    printf("sec_abi: hostile system call arguments\n");
    errno = 0;
    EXPECT("write() from kernel text address -> EFAULT", write(1, KERNEL_TEXT, 16) == -1 && errno == EFAULT);
    errno = 0;
    EXPECT("write() from kernel direct map -> EFAULT", write(1, DIRECT_MAP, 16) == -1 && errno == EFAULT);
    errno = 0;
    EXPECT("write() from non-canonical address -> EFAULT", write(1, NONCANON, 16) == -1 && errno == EFAULT);
    errno = 0;
    EXPECT("write() with length wrapping the address space -> EFAULT",
           write(1, (void *)0x7ffffffff000UL, (size_t)-1) == -1 && errno == EFAULT);
    errno = 0;
    EXPECT("uname() into kernel memory -> EFAULT", uname((struct utsname *)KERNEL_TEXT) == -1 && errno == EFAULT);
    errno = 0;
    EXPECT("getrandom() into kernel memory -> EFAULT", getrandom(DIRECT_MAP, 32, 0) == -1 && errno == EFAULT);
    errno = 0;
    EXPECT("getrandom() into read-only memory -> EFAULT", getrandom((void *)main, 32, 0) == -1 && errno == EFAULT);

    EXPECT("mmap(PROT_WRITE|PROT_EXEC) refused (W^X)",
           mmap(NULL, pg, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
    void *p = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT("mprotect() adding EXEC to writable page refused (W^X)",
           p != MAP_FAILED && mprotect(p, pg, PROT_READ | PROT_WRITE | PROT_EXEC) == -1);
    EXPECT("mmap() of the NULL page refused",
           mmap((void *)0, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED);
    EXPECT("mmap() into kernel half refused",
           mmap(KERNEL_TEXT, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED);
    EXPECT("munmap() of kernel range refused", munmap(KERNEL_TEXT, pg) == -1);
    EXPECT("mprotect() of kernel range refused", mprotect(KERNEL_TEXT, pg, PROT_READ | PROT_WRITE) == -1);
    EXPECT("arch_prctl(SET_FS, kernel address) refused",
           syscall(SYS_arch_prctl, 0x1002, 0xffffffff80000000UL) == -1);
    EXPECT("arch_prctl(SET_GS, non-canonical address) refused",
           syscall(SYS_arch_prctl, 0x1001, 0x0000800000000000UL) == -1);
    errno = 0;
    EXPECT("unknown system call -> ENOSYS", syscall(999) == -1 && errno == ENOSYS);

    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    EXPECT("getrandom() returns distinct, non-zero data",
           getrandom(a, 32, 0) == 32 && getrandom(b, 32, 0) == 32 && memcmp(a, b, 32) != 0);

    printf("sec_abi: %d failure(s)\n", failures);
    return failures != 0;
}
