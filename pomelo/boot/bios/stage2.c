/* Pomelo BIOS boot loader, stage 2 (32-bit protected mode, flat segments, interrupts off).
 *
 * Does for a legacy BIOS what uefi/ does for UEFI firmware: gather the facts (memory map, frame
 * buffer, ACPI/SMBIOS tables, command line), load kernel.elf, build page tables and enter the
 * kernel's `_start_uefi` in 64-bit mode with the same hand-off block (src/arch/handoff.rs).
 *
 * BIOS services are called through bios_intcall() (stage2.S), which drops to real mode for the
 * duration of one INT.  Everything coming from the BIOS is untrusted: every count and length is
 * bounded before use.  Written from the public BIOS/VBE/ACPI/SMBIOS/ELF specifications.
 */
#include "handoff.h"

#define PAGE 4096ULL
#define GIB (1ULL << 30)
#define KERNEL_VMA 0xffffffff80000000ULL
#define MAX_DIRECT (64 * GIB)

/* Low memory layout (see stage2.S). */
#define BOUNCE 0x20000u
#define BOUNCE_SECTORS 127u

struct biosregs {
    u32 eax, ebx, ecx, edx, esi, edi, ebp, eflags;
    u16 ds, es, fs, gs;
} __attribute__((packed));
extern struct biosregs bregs;
extern void bios_intcall(int n);
extern void enter_long(u32 cr3, u32 entry_lo, u32 entry_hi, u32 handoff, u32 gdtr) __attribute__((noreturn));
extern char gdt_start[];
extern const u32 gdt_copy_size[];

struct s2_header {
    char magic[8];
    u32 version, flags;
    u64 kernel_lba, kernel_sectors;
    u32 stage2_sectors, cmdline_len;
    char cmdline[512];
};
extern struct s2_header s2hdr;
#define FLAG_QUIET 1u

/* ---- basic helpers ------------------------------------------------------------------------ */

static inline void outb(u16 p, u8 v) { __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(p)); }
static inline u8 inb(u16 p) {
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(p));
    return v;
}
static inline void io_wait(void) { outb(0x80, 0); }

static void *memcpy(void *d, const void *s, u32 n) {
    void *r = d;
    __asm__ volatile("rep movsl" : "+D"(d), "+S"(s), "+c"(*(&(u32){n >> 2})) : : "memory");
    n &= 3;
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    return r;
}
static void *memset(void *d, int c, u32 n) {
    void *r = d;
    u32 q = n >> 2, v = (u8)c * 0x01010101u;
    __asm__ volatile("rep stosl" : "+D"(d), "+c"(q) : "a"(v) : "memory");
    n &= 3;
    __asm__ volatile("rep stosb" : "+D"(d), "+c"(n) : "a"(v) : "memory");
    return r;
}
static int memcmp(const void *a, const void *b, u32 n) {
    const u8 *x = a, *y = b;
    while (n--) {
        if (*x != *y) return *x - *y;
        x++, y++;
    }
    return 0;
}

/* ---- output: BIOS teletype and COM1 -------------------------------------------------------- */

static int screen_on = 1;
static int quiet;

static void serial_init(void) {
    outb(0x3f9, 0);
    outb(0x3fb, 0x80);
    outb(0x3f8, 1); /* 115200 baud */
    outb(0x3f9, 0);
    outb(0x3fb, 0x03);
    outb(0x3fa, 0xc7);
    outb(0x3fc, 0x03);
}

static void serial_putc(char c) {
    /* A missing UART reads back 0xFF (transmitter always "empty"); bound the wait for a stuck one. */
    for (u32 i = 0; i < 100000 && !(inb(0x3fd) & 0x20); i++) io_wait();
    outb(0x3f8, c);
}

static void putc(char c) {
    if (c == '\n') putc('\r');
    serial_putc(c);
    if (screen_on && !quiet) {
        bregs.eax = 0x0e00 | (u8)c;
        bregs.ebx = 0x0007;
        bios_intcall(0x10);
    }
}

static void puts(const char *s) {
    while (*s) putc(*s++);
}

static void put_hex(u64 v) {
    static const char d[] = "0123456789abcdef";
    int started = 0;
    puts("0x");
    for (int i = 60; i >= 0; i -= 4) {
        u32 n = (u32)((v >> i) & 15);
        if (n || started || i == 0) {
            putc(d[n]);
            started = 1;
        }
    }
}

static void put_dec(u32 v) {
    char b[11];
    int n = 0;
    do {
        b[n++] = '0' + v % 10;
        v /= 10;
    } while (v);
    while (n) putc(b[--n]);
}

/* Progress line: "pomelo-bios: <what>" (+ optional number). */
static void say(const char *what) {
    puts("pomelo-bios: ");
    puts(what);
    putc('\n');
}
static void say_hex(const char *what, u64 v) {
    puts("pomelo-bios: ");
    puts(what);
    put_hex(v);
    putc('\n');
}
static void say_dec(const char *what, u32 v, const char *tail) {
    puts("pomelo-bios: ");
    puts(what);
    put_dec(v);
    puts(tail);
    putc('\n');
}

__attribute__((noreturn)) static void fatal(const char *msg) {
    quiet = 0;
    puts("\npomelo-bios: FATAL: ");
    puts(msg);
    puts("\npomelo-bios: system halted. Report the lines above when asking for help.\n");
    for (;;) __asm__ volatile("cli; hlt");
}

/* ---- BIOS call helpers ---------------------------------------------------------------------- */

static void regs_clear(void) { memset(&bregs, 0, sizeof bregs); }
static inline int cf(void) { return bregs.eflags & 1; }
static inline void set_es_di(u32 linear) {
    bregs.es = (u16)(linear >> 4);
    bregs.edi = linear & 15;
}

/* Scratch buffers in stage 2's .bss (0x10000..): reachable by the BIOS as segment:offset. */
static u8 vbe_info[512] __attribute__((aligned(16)));
static u8 vbe_mode[256] __attribute__((aligned(16)));
static u8 e820_buf[32] __attribute__((aligned(16)));
static u8 drive_params[64] __attribute__((aligned(16)));
static struct {
    u8 size, res;
    u16 count, off, seg;
    u64 lba;
} dap __attribute__((aligned(16)));

static u32 boot_drive;

/* ---- A20 ------------------------------------------------------------------------------------ */

/* With A20 off, 0x101000 aliases 0x001000. */
static int a20_enabled(void) {
    volatile u32 *lo = (volatile u32 *)0x1000, *hi = (volatile u32 *)0x101000;
    u32 s_lo = *lo, s_hi = *hi;
    int on;
    *lo = 0x12345678;
    *hi = 0xa5a5a5a5;
    io_wait();
    on = *lo == 0x12345678;
    *hi = s_hi;
    *lo = s_lo;
    return on;
}

static int a20_wait_ok(void) {
    for (u32 i = 0; i < 20; i++) {
        if (a20_enabled()) return 1;
        for (u32 j = 0; j < 1000; j++) io_wait();
    }
    return 0;
}

static int kbc_wait_input(void) {
    for (u32 i = 0; i < 100000; i++)
        if (!(inb(0x64) & 2)) return 1;
    return 0;
}

static const char *a20_enable(void) {
    if (a20_enabled()) return "already on";
    /* 1. BIOS: INT 15h AX=2401h */
    regs_clear();
    bregs.eax = 0x2401;
    bios_intcall(0x15);
    if (a20_wait_ok()) return "BIOS";
    /* 2. keyboard controller output port */
    if (kbc_wait_input()) {
        outb(0x64, 0xd1);
        if (kbc_wait_input()) {
            outb(0x60, 0xdf);
            kbc_wait_input();
            if (a20_wait_ok()) return "keyboard controller";
        }
    }
    /* 3. fast A20 (port 0x92); bit 0 would reset the machine, keep it clear. */
    u8 v = inb(0x92);
    if (v != 0xff) {
        outb(0x92, (v | 2) & ~1);
        if (a20_wait_ok()) return "port 0x92";
    }
    fatal("cannot enable the A20 line (tried BIOS, keyboard controller, port 0x92)");
}

/* ---- disk ------------------------------------------------------------------------------------ */

static u32 sectors_per_call = BOUNCE_SECTORS;
static u64 disk_total_sectors; /* 0 = unknown */

/* Read `count` (<= BOUNCE_SECTORS) sectors at `lba` into the bounce buffer; retry with resets. */
static int disk_read_once(u64 lba, u32 count) {
    for (int attempt = 0; attempt < 4; attempt++) {
        dap.size = 16;
        dap.res = 0;
        dap.count = count;
        dap.off = BOUNCE & 15;
        dap.seg = BOUNCE >> 4;
        dap.lba = lba;
        regs_clear();
        bregs.eax = 0x4200;
        bregs.edx = boot_drive;
        bregs.ds = (u16)((u32)&dap >> 4);
        bregs.esi = (u32)&dap & 15;
        bios_intcall(0x13);
        if (!cf()) return 1;
        regs_clear();
        bregs.eax = 0; /* reset disk system */
        bregs.edx = boot_drive;
        bios_intcall(0x13);
    }
    return 0;
}

/* Read `len` bytes at byte offset `off` of the kernel image area into physical memory `dst`. */
static void kernel_read(u64 off, u32 dst, u32 len) {
    u64 end = off + len;
    if (end > s2hdr.kernel_sectors * 512) fatal("kernel image is shorter than the ELF headers claim");
    while (len) {
        u32 skip = (u32)(off & 511);
        u64 sector = s2hdr.kernel_lba + (off >> 9);
        u32 want = (skip + len + 511) >> 9;
        if (want > sectors_per_call) want = sectors_per_call;
        while (!disk_read_once(sector, want)) {
            if (want == 1) {
                puts("pomelo-bios: disk error at LBA ");
                put_hex(sector);
                putc('\n');
                fatal("disk read error (BIOS INT 13h), retried with resets");
            }
            /* Some BIOSes (USB, old IDE) cap a transfer below 127 sectors. */
            want = (want + 1) / 2;
            sectors_per_call = want;
        }
        u32 n = want * 512 - skip;
        if (n > len) n = len;
        memcpy((void *)dst, (void *)(BOUNCE + skip), n);
        dst += n;
        off += n;
        len -= n;
    }
}

/* ---- memory map ------------------------------------------------------------------------------ */

#define E820_RAM 1
#define E820_RESERVED 2
#define E820_ACPI 3
#define E820_NVS 4
#define E820_BAD 5
#define E820_PMEM 7
#define MAX_E820 128

struct e820 {
    u64 start, end;
    u32 type;
};
static struct e820 raw_map[MAX_E820];
static struct e820 map[MAX_E820 * 2 + 2];
static u32 raw_n, map_n;

static void raw_add(u64 start, u64 len, u32 type) {
    if (!len || raw_n >= MAX_E820) return;
    u64 end = start + len;
    if (end < start) end = ~0ULL; /* wrapped: clamp */
    raw_map[raw_n].start = start;
    raw_map[raw_n].end = end;
    raw_map[raw_n].type = type;
    raw_n++;
}

static const char *e820_method;

static void e820_collect(void) {
    u32 cont = 0;
    int first = 1;
    e820_method = "E820";
    for (u32 guard = 0; guard < 256; guard++) {
        regs_clear();
        memset(e820_buf, 0, sizeof e820_buf);
        *(u32 *)(e820_buf + 20) = 1; /* ACPI 3.0 "enabled" bit: stays 1 for 20-byte answers */
        bregs.eax = 0xe820;
        bregs.ebx = cont;
        bregs.ecx = 24;
        bregs.edx = 0x534d4150;
        set_es_di((u32)e820_buf);
        bios_intcall(0x15);
        if (cf() || bregs.eax != 0x534d4150) break;
        u32 len = bregs.ecx;
        if (len >= 20) {
            u64 b = *(u64 *)e820_buf, l = *(u64 *)(e820_buf + 8);
            u32 t = *(u32 *)(e820_buf + 16);
            int enabled = len < 24 || (*(u32 *)(e820_buf + 20) & 1);
            if (enabled) raw_add(b, l, t);
        }
        first = 0;
        cont = bregs.ebx;
        if (!cont) break;
    }
    if (!first && raw_n) return;

    /* Fallback 1: INT 15h AX=E801h (memory between 1 and 16 MiB in KiB, above 16 MiB in 64 KiB). */
    raw_n = 0;
    regs_clear();
    bregs.eax = 0xe801;
    bios_intcall(0x15);
    if (!cf() && (bregs.eax & 0xffff) != 0x86) {
        u32 lo = bregs.eax & 0xffff, hi = bregs.ebx & 0xffff;
        if (!lo && !hi) {
            lo = bregs.ecx & 0xffff;
            hi = bregs.edx & 0xffff;
        }
        if (lo > 0x3c00) lo = 0x3c00;
        e820_method = "E801";
        regs_clear();
        bios_intcall(0x12); /* conventional memory in KiB */
        u32 conv = bregs.eax & 0xffff;
        if (conv < 64 || conv > 640) conv = 639;
        raw_add(0, (u64)conv * 1024, E820_RAM);
        raw_add(0x100000, (u64)lo * 1024, E820_RAM);
        if (hi) raw_add(0x1000000, (u64)hi * 65536, E820_RAM);
        return;
    }
    /* Fallback 2: INT 15h AH=88h (KiB above 1 MiB, at most 64 MiB). */
    regs_clear();
    bregs.eax = 0x8800;
    bios_intcall(0x15);
    if (!cf() && (bregs.eax & 0xffff)) {
        e820_method = "88h";
        regs_clear();
        bios_intcall(0x12);
        u32 conv = bregs.eax & 0xffff;
        if (conv < 64 || conv > 640) conv = 639;
        raw_add(0, (u64)conv * 1024, E820_RAM);
        raw_add(0x100000, (u64)(bregs.eax & 0xffff) * 1024, E820_RAM);
        return;
    }
    fatal("the BIOS reports no memory map (INT 15h E820, E801 and 88h all failed)");
}

/* Overlap resolution: split at every boundary; in each piece the most restrictive type wins. */
static int type_rank(u32 t) {
    switch (t) {
    case E820_RAM: return 1;
    case E820_ACPI: return 2;
    case E820_PMEM: return 3;
    case E820_NVS: return 4;
    case E820_BAD: return 5;
    default: return 6;
    }
}

static void e820_sanitize(void) {
    static u64 bnd[MAX_E820 * 2];
    u32 nb = 0;
    for (u32 i = 0; i < raw_n; i++) {
        bnd[nb++] = raw_map[i].start;
        bnd[nb++] = raw_map[i].end;
    }
    for (u32 i = 1; i < nb; i++) { /* insertion sort */
        u64 v = bnd[i];
        u32 j = i;
        while (j && bnd[j - 1] > v) {
            bnd[j] = bnd[j - 1];
            j--;
        }
        bnd[j] = v;
    }
    map_n = 0;
    for (u32 i = 0; i + 1 < nb; i++) {
        u64 a = bnd[i], b = bnd[i + 1];
        if (a == b) continue;
        int best = 0;
        u32 bt = 0;
        for (u32 k = 0; k < raw_n; k++)
            if (raw_map[k].start <= a && raw_map[k].end >= b) {
                u32 t = raw_map[k].type;
                if (t < 1 || t > 7 || t == 6) t = E820_RESERVED;
                if (type_rank(t) > best) {
                    best = type_rank(t);
                    bt = t;
                }
            }
        if (!best) continue;
        if (map_n && map[map_n - 1].end == a && map[map_n - 1].type == bt) {
            map[map_n - 1].end = b;
        } else if (map_n < sizeof map / sizeof map[0]) {
            map[map_n].start = a;
            map[map_n].end = b;
            map[map_n].type = bt;
            map_n++;
        }
    }
}

/* ---- firmware tables ------------------------------------------------------------------------- */

static int checksum_ok(const u8 *p, u32 n) {
    u8 s = 0;
    while (n--) s += *p++;
    return s == 0;
}

static u32 rsdp_addr;
static u32 rsdp_rev;

static int rsdp_try(u32 a) {
    const u8 *p = (const u8 *)a;
    if (memcmp(p, "RSD PTR ", 8) || !checksum_ok(p, 20)) return 0;
    rsdp_addr = a;
    rsdp_rev = p[15] >= 2 ? 2 : 1;
    if (p[15] >= 2) {
        u32 len = *(const u32 *)(p + 20);
        if (len < 36 || len > 4096 || !checksum_ok(p, len)) rsdp_rev = 1; /* extended part bad: use the RSDT */
    }
    return 1;
}

static void find_rsdp(void) {
    volatile u16 *bda_ebda = (volatile u16 *)(u32)0x40e; /* BIOS data area: EBDA segment */
    u32 ebda = (u32)*bda_ebda << 4;
    if (ebda >= 0x70000 && ebda < 0xa0000)
        for (u32 a = ebda; a < ebda + 1024 && a < 0xa0000; a += 16)
            if (rsdp_try(a)) return;
    for (u32 a = 0xe0000; a < 0x100000; a += 16)
        if (rsdp_try(a)) return;
}

static u32 smb_table, smb_len;
static u8 smb_major, smb_minor;

static void find_smbios(void) {
    for (u32 a = 0xf0000; a < 0x100000; a += 16) {
        const u8 *p = (const u8 *)a;
        if (!memcmp(p, "_SM3_", 5)) {
            u32 elen = p[6];
            if (elen < 0x18 || !checksum_ok(p, elen)) continue;
            u64 addr = *(const u64 *)(p + 0x10);
            u32 max = *(const u32 *)(p + 0x0c);
            if (addr >> 32 || !max) continue;
            smb_table = (u32)addr;
            smb_len = max;
            smb_major = p[7];
            smb_minor = p[8];
            return;
        }
    }
    for (u32 a = 0xf0000; a < 0x100000; a += 16) {
        const u8 *p = (const u8 *)a;
        if (!memcmp(p, "_SM_", 4)) {
            u32 elen = p[5];
            if (elen < 0x1f || !checksum_ok(p, elen) || memcmp(p + 0x10, "_DMI_", 5)) continue;
            u32 len = *(const u16 *)(p + 0x16), addr = *(const u32 *)(p + 0x18);
            if (!len || !addr) continue;
            smb_table = addr;
            smb_len = len;
            smb_major = p[6];
            smb_minor = p[7];
            return;
        }
    }
}

/* ---- VBE frame buffer -------------------------------------------------------------------------- */

static struct fbinfo fb;

static int vbe_getinfo(void) {
    memset(vbe_info, 0, sizeof vbe_info);
    memcpy(vbe_info, "VBE2", 4); /* ask for VBE 2.0+ data */
    regs_clear();
    bregs.eax = 0x4f00;
    set_es_di((u32)vbe_info);
    bios_intcall(0x10);
    return (bregs.eax & 0xffff) == 0x004f && !memcmp(vbe_info, "VESA", 4) && *(u16 *)(vbe_info + 4) >= 0x0200;
}

static int vbe_modeinfo(u16 mode) {
    memset(vbe_mode, 0, sizeof vbe_mode);
    regs_clear();
    bregs.eax = 0x4f01;
    bregs.ecx = mode;
    set_es_di((u32)vbe_mode);
    bios_intcall(0x10);
    return (bregs.eax & 0xffff) == 0x004f;
}

static void text_mode(void) {
    regs_clear();
    bregs.eax = 0x0003;
    bios_intcall(0x10);
}

#define MAX_MODES 256

/* Try to set `mode` (linear); fill `fb` from its mode info (still in vbe_mode). */
static int vbe_set(u16 mode) {
    if (!vbe_modeinfo(mode)) return 0;
    u32 w = *(u16 *)(vbe_mode + 0x12), h = *(u16 *)(vbe_mode + 0x14);
    u32 pitch = *(u16 *)(vbe_mode + 0x10);
    u8 rs = vbe_mode[0x1f], rp = vbe_mode[0x20], gs = vbe_mode[0x21], gp = vbe_mode[0x22];
    u8 bs = vbe_mode[0x23], bp = vbe_mode[0x24], xs = vbe_mode[0x25], xp = vbe_mode[0x26];
    u32 base = *(u32 *)(vbe_mode + 0x28);
    u16 ver = *(u16 *)(vbe_info + 4);
    if (ver >= 0x0300 && *(u16 *)(vbe_mode + 0x32)) pitch = *(u16 *)(vbe_mode + 0x32);
    regs_clear();
    bregs.eax = 0x4f02;
    bregs.ebx = mode | 0x4000; /* linear frame buffer, clear memory */
    bios_intcall(0x10);
    if ((bregs.eax & 0xffff) != 0x004f) return 0;
    screen_on = 0; /* graphics mode: the BIOS teletype is slow and pointless; serial only from here */
    /* The scan line length may have changed: ask (AX=4F06h BL=1 = get). */
    regs_clear();
    bregs.eax = 0x4f06;
    bregs.ebx = 1;
    bios_intcall(0x10);
    if ((bregs.eax & 0xffff) == 0x004f && (bregs.ebx & 0xffff) >= w * 4) pitch = bregs.ebx & 0xffff;
    if (pitch < w * 4) pitch = w * 4;
    fb.base = base;
    fb.size = (u64)pitch * h;
    fb.width = w;
    fb.height = h;
    fb.stride_px = pitch / 4;
    fb.red_mask = rs ? (((1u << rs) - 1) << rp) : 0;
    fb.green_mask = gs ? (((1u << gs) - 1) << gp) : 0;
    fb.blue_mask = bs ? (((1u << bs) - 1) << bp) : 0;
    fb.reserved_mask = xs ? (((1u << xs) - 1) << xp) : 0;
    if (rp == 0 && gp == 8 && bp == 16 && rs == 8 && gs == 8 && bs == 8) fb.format = FB_RGBX;
    else if (bp == 0 && gp == 8 && rp == 16 && rs == 8 && gs == 8 && bs == 8) fb.format = FB_BGRX;
    else fb.format = FB_MASK;
    return 1;
}

static const char *vbe_setup(void) {
    if (!vbe_getinfo()) return "no VBE 2.0 (text console only)";
    u32 lp = *(u32 *)(vbe_info + 0x0e); /* far pointer to the mode list: offset, segment */
    u32 list = ((lp >> 16) << 4) + (lp & 0xffff);
    if (list < 0x500 || list > 0xffff0) return "VBE mode list pointer invalid";
    u16 cand_exact = 0, cand_ge = 0, cand_lt = 0;
    u32 ge_area = ~0u, lt_area = 0;
    for (u32 i = 0; i < MAX_MODES; i++) {
        if (list + 2 * i + 2 > 0x100000) break;
        u16 m = *(u16 *)(list + 2 * i);
        if (m == 0xffff) break;
        if (!vbe_modeinfo(m)) continue;
        u16 attr = *(u16 *)vbe_mode;
        u32 w = *(u16 *)(vbe_mode + 0x12), h = *(u16 *)(vbe_mode + 0x14);
        /* supported, graphics, linear frame buffer; direct colour at 32 bits per pixel */
        if ((attr & 0x91) != 0x91 || vbe_mode[0x19] != 32 || vbe_mode[0x1b] != 6 || !*(u32 *)(vbe_mode + 0x28)) continue;
        if (w < 640 || h < 480 || w > 2560 || h > 1600) continue;
        u32 area = w * h;
        if (w == 1024 && h == 768) cand_exact = m;
        else if (area >= 1024 * 768 && area < ge_area) {
            ge_area = area;
            cand_ge = m;
        } else if (area < 1024 * 768 && area > lt_area) {
            lt_area = area;
            cand_lt = m;
        }
    }
    u16 order[3] = {cand_exact, cand_ge, cand_lt};
    for (int i = 0; i < 3; i++) {
        if (!order[i]) continue;
        if (vbe_set(order[i])) {
            say_hex("VBE mode ", order[i]);
            return "linear frame buffer";
        }
        text_mode();
        screen_on = 1;
    }
    return "no usable 32 bpp linear VBE mode";
}

/* ---- CPU ---------------------------------------------------------------------------------------- */

static void check_cpu(void) {
    u32 a, b, c, d, f1, f2;
    /* CPUID present iff EFLAGS.ID (bit 21) can be toggled. */
    __asm__ volatile("pushfl; pushfl; popl %0; movl %0, %1; xorl $0x200000, %0; pushl %0; popfl; pushfl; popl %0; popfl"
                     : "=&r"(f1), "=&r"(f2) : : "cc");
    if (!((f1 ^ f2) & 0x200000)) fatal("this CPU has no CPUID: not a 64-bit processor");
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(0x80000000u));
    if (a < 0x80000001u) fatal("this CPU is not 64-bit capable (no extended CPUID)");
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(0x80000001u));
    if (!(d & (1u << 29))) fatal("this CPU does not support long mode (64-bit)");
}

/* ---- ELF + hand-off ------------------------------------------------------------------------------ */

struct seg {
    u64 off, paddr, vaddr, filesz, memsz;
};

static struct seg segs[8];
static u32 nsegs;
static u64 min_paddr, kimage_size, kentry;

static void elf_headers(void) {
    static u8 hdr[4096] __attribute__((aligned(16)));
    kernel_read(0, (u32)hdr, 4096 > s2hdr.kernel_sectors * 512 ? (u32)(s2hdr.kernel_sectors * 512) : 4096);
    if (memcmp(hdr, "\x7f" "ELF", 4) || hdr[4] != 2 || hdr[5] != 1 || *(u16 *)(hdr + 16) != 2 || *(u16 *)(hdr + 18) != 62)
        fatal("kernel image is not an x86-64 ELF executable (wrong boot.cfg LBA or a damaged disk?)");
    u32 phoff = (u32)*(u64 *)(hdr + 32);
    u32 phentsize = *(u16 *)(hdr + 54), phnum = *(u16 *)(hdr + 56);
    if (phentsize != 56 || !phnum || phnum > 16 || phoff > 4096 - 56 * phnum) fatal("unsupported ELF program header table");
    min_paddr = ~0ULL;
    u64 max_end = 0;
    for (u32 i = 0; i < phnum; i++) {
        const u8 *p = hdr + phoff + 56 * i;
        u32 type = *(u32 *)p;
        u64 off = *(u64 *)(p + 8), va = *(u64 *)(p + 16), pa = *(u64 *)(p + 24), fsz = *(u64 *)(p + 32), msz = *(u64 *)(p + 40);
        if (type == 1 && msz) {
            if (fsz > msz || nsegs == 8 || ((va ^ pa) & 0xfff) || pa + msz < pa || off + fsz < off) fatal("malformed PT_LOAD in the kernel");
            segs[nsegs].off = off, segs[nsegs].paddr = pa, segs[nsegs].vaddr = va;
            segs[nsegs].filesz = fsz, segs[nsegs].memsz = msz;
            nsegs++;
            if (pa < min_paddr) min_paddr = pa;
            if (pa + msz > max_end) max_end = pa + msz;
        } else if (type == 4 && fsz >= 24 && fsz <= 512) {
            static u8 note[512] __attribute__((aligned(16)));
            kernel_read(off, (u32)note, (u32)fsz);
            u32 pos = 0;
            while (pos + 12 <= fsz) {
                u32 nsz = *(u32 *)(note + pos), dsz = *(u32 *)(note + pos + 4), ty = *(u32 *)(note + pos + 8);
                u32 name = pos + 12, desc = name + ((nsz + 3) & ~3u);
                if (nsz > 64 || dsz > 64 || desc + dsz > fsz) break;
                if (ty == 1 && nsz == 7 && !memcmp(note + name, "Pomelo", 7) && dsz == 8) kentry = *(u64 *)(note + desc);
                pos = desc + ((dsz + 3) & ~3u);
            }
        }
    }
    if (!nsegs || kentry < KERNEL_VMA) fatal("kernel has no PT_LOAD or no Pomelo 64-bit entry note");
    kimage_size = (max_end - min_paddr + PAGE - 1) & ~(PAGE - 1);
    if (kimage_size > GIB) fatal("kernel image larger than 1 GiB");
}

/* Bump allocator inside the loader's chunk. */
static u32 bump_next, bump_end;
static u32 bump_pages(u32 n) {
    u32 p = bump_next;
    bump_next += n * PAGE;
    if (bump_next > bump_end || bump_next < p) fatal("internal error: loader allocation too small");
    return p;
}

static void map_page(u32 pml4, u64 va, u64 pa) {
    volatile u64 *t = (volatile u64 *)pml4;
    for (int shift = 39; shift >= 21; shift -= 9) {
        u32 idx = (u32)((va >> shift) & 511);
        if (!(t[idx] & 1)) t[idx] = (u64)bump_pages(1) | 3;
        t[idx] = t[idx]; /* keep the compiler honest about volatile ordering */
        t = (volatile u64 *)(u32)(t[idx] & 0xfffff000u);
    }
    t[(va >> 12) & 511] = pa | 3;
}

struct efi_desc {
    u32 type, pad;
    u64 phys, virt, pages, attr;
};

static u32 efi_type(u32 t) {
    switch (t) {
    case E820_RAM: return 7;
    case E820_ACPI: return 9;
    case E820_NVS: return 10;
    case E820_PMEM: return 14;
    default: return 0;
    }
}

void main32(u32 drive) {
    boot_drive = drive & 0xff;
    serial_init();
    quiet = s2hdr.flags & FLAG_QUIET;
    puts("\nPomelo BIOS loader\n");
    say_hex("boot drive ", boot_drive);
    if (memcmp(s2hdr.magic, "POMELOB2", 8) || s2hdr.version != 1) fatal("stage 2 header damaged");
    if (!s2hdr.kernel_sectors) fatal("no kernel configured (the installer must patch the stage 2 header)");

    /* EDD: required for LBA reads (CHS-only BIOSes cannot reach beyond the first 8 GiB anyway). */
    regs_clear();
    bregs.eax = 0x4100;
    bregs.ebx = 0x55aa;
    bregs.edx = boot_drive;
    bios_intcall(0x13);
    if (cf() || (bregs.ebx & 0xffff) != 0xaa55 || !(bregs.ecx & 1))
        fatal("this BIOS has no INT 13h extensions (EDD); booting from this drive is not supported");
    drive_params[0] = 0x1e; /* buffer size in: 30 bytes */
    drive_params[1] = 0;
    regs_clear();
    bregs.eax = 0x4800;
    bregs.edx = boot_drive;
    bregs.ds = (u16)((u32)drive_params >> 4);
    bregs.esi = (u32)drive_params & 15;
    bios_intcall(0x13);
    if (!cf()) {
        u32 bps = *(u16 *)(drive_params + 0x18);
        disk_total_sectors = *(u64 *)(drive_params + 0x10);
        say_dec("disk sector size ", bps, " bytes");
        if (bps && bps != 512) fatal("drive sectors are not 512 bytes (4Kn / CD emulation): not supported");
    }

    puts("pomelo-bios: A20: ");
    puts(a20_enable());
    putc('\n');

    check_cpu();
    e820_collect();
    e820_sanitize();
    puts("pomelo-bios: memory map via ");
    puts(e820_method);
    puts(": ");
    put_dec(map_n);
    puts(" ranges\n");
    u64 ram_top = 0, ram_total = 0;
    for (u32 i = 0; i < map_n; i++) {
        u32 t = map[i].type;
        if (t == E820_RAM) ram_total += map[i].end - map[i].start;
        if (t == E820_RAM || t == E820_ACPI || t == E820_NVS) {
            if (map[i].end > ram_top) ram_top = map[i].end;
        }
    }
    say_dec("usable RAM ", (u32)(ram_total >> 20), " MiB");
    if (!ram_total || ram_top < 0x200000) fatal("not enough memory");

    find_rsdp();
    if (rsdp_addr) say_hex("ACPI RSDP at ", rsdp_addr);
    else say("no ACPI RSDP found");
    find_smbios();
    if (smb_table) {
        puts("pomelo-bios: SMBIOS ");
        put_dec(smb_major);
        putc('.');
        put_dec(smb_minor);
        puts(" table at ");
        put_hex(smb_table);
        putc('\n');
    } else say("no SMBIOS entry point found");

    elf_headers();
    say_dec("kernel image ", (u32)(kimage_size >> 10), " KiB");

    /* Where to put the image: the first usable range at or above 1 MiB that holds image + chunk. */
    u64 base = 0, need = kimage_size + (2 << 20) + (u64)(ram_top >> 30) * PAGE + (map_n * 40 + 4095) + (smb_len + 4095);
    for (u32 i = 0; i < map_n && !base; i++) {
        if (map[i].type != E820_RAM) continue;
        u64 s = map[i].start < 0x100000 ? 0x100000 : map[i].start;
        s = (s + 0xfff) & ~0xfffULL;
        if (s < map[i].end && map[i].end - s >= need && s + need <= 0xffffffffULL) base = s;
    }
    if (!base) fatal("no RAM range above 1 MiB (below 4 GiB) large enough for the kernel");
    say_hex("kernel loads at ", base);

    /* Load: zero the image area (bss and padding), then stream each segment off the disk. */
    memset((void *)(u32)base, 0, (u32)kimage_size);
    u32 total_read = 0, dots = 0;
    for (u32 i = 0; i < nsegs; i++) {
        u32 dst = (u32)base + (u32)(segs[i].paddr - min_paddr);
        u64 left = segs[i].filesz, off = segs[i].off;
        while (left) {
            u32 n = left > (4u << 20) ? (4u << 20) : (u32)left;
            kernel_read(off, dst, n);
            dst += n, off += n, left -= n;
            total_read += n;
            if (total_read >> 22 != dots) {
                dots = total_read >> 22;
                putc('.');
            }
        }
    }
    putc('\n');
    say_dec("kernel loaded, ", total_read >> 10, " KiB read");

    /* The loader chunk, right behind the image (the kernel keeps it out of its allocator). */
    u32 ngib = (u32)((ram_top + GIB - 1) >> 30);
    if (ngib < 4) ngib = 4; /* legacy low memory, PCI window, frame buffer */
    if (ngib > MAX_DIRECT >> 30) ngib = MAX_DIRECT >> 30;
    u32 map_bytes = (map_n + 1) * sizeof(struct efi_desc);
    u32 chunk_pages = 3 /* handoff, gdt, spare */ + 3 + ngib + 2 + (u32)(kimage_size >> 21) + 5 + ((map_bytes + 4095) >> 12) + ((smb_len + 4095) >> 12) + 2;
    u32 chunk = (u32)(base + kimage_size);
    memset((void *)chunk, 0, chunk_pages * PAGE);
    bump_next = chunk;
    bump_end = chunk + chunk_pages * PAGE;
    u32 ho_pa = bump_pages(1), gdt_pa = bump_pages(1);
    bump_pages(1);
    u32 pml4 = bump_pages(1), pdpt_lo = bump_pages(1), pdpt_hi = bump_pages(1);
    for (u32 g = 0; g < ngib; g++) {
        u32 pd = bump_pages(1);
        *(u64 *)(pdpt_lo + 8 * g) = (u64)pd | 3;
        for (u32 j = 0; j < 512; j++) *(u64 *)(pd + 8 * j) = ((u64)g << 30 | (u64)j << 21) | 0x83;
    }
    *(u64 *)pml4 = (u64)pdpt_lo | 3;
    *(u64 *)(pml4 + 256 * 8) = (u64)pdpt_lo | 3;
    *(u64 *)(pml4 + 511 * 8) = (u64)pdpt_hi | 3;
    for (u32 i = 0; i < nsegs; i++) {
        if (segs[i].vaddr < KERNEL_VMA) continue; /* the 32-bit PVH stub */
        u64 start = segs[i].vaddr & ~(PAGE - 1), end = (segs[i].vaddr + segs[i].memsz + PAGE - 1) & ~(PAGE - 1);
        for (u64 va = start; va < end; va += PAGE)
            map_page(pml4, va, base + (segs[i].paddr & ~(PAGE - 1)) - min_paddr + (va - start));
    }

    /* GDT and its pseudo-descriptor live in the chunk (stage 2's low memory is reclaimed later). */
    memcpy((void *)gdt_pa, gdt_start, (u32)gdt_copy_size);
    u32 gdtr = gdt_pa + 64;
    *(u16 *)gdtr = (u16)((u32)gdt_copy_size - 1);
    *(u32 *)(gdtr + 2) = gdt_pa;

    /* Memory map as EFI descriptors; usable ranges shrink to whole pages, everything else grows. */
    u32 mmap_pa = bump_pages((map_bytes + 4095) >> 12);
    struct efi_desc *d = (struct efi_desc *)mmap_pa;
    u32 nd = 0;
    for (u32 i = 0; i < map_n; i++) {
        u64 s = map[i].start, e = map[i].end;
        if (map[i].type == E820_RAM) {
            s = (s + PAGE - 1) & ~(PAGE - 1);
            e &= ~(PAGE - 1);
        } else {
            s &= ~(PAGE - 1);
            e = e > ~0ULL - PAGE ? ~(PAGE - 1) : (e + PAGE - 1) & ~(PAGE - 1);
        }
        if (e <= s) continue;
        d[nd].type = efi_type(map[i].type);
        d[nd].phys = s;
        d[nd].pages = (e - s) >> 12;
        d[nd].attr = 0xf; /* UC | WC | WT | WB */
        nd++;
    }

    u32 smb_pa = 0;
    if (smb_table && smb_len && smb_len <= 256 * 1024 && (u64)smb_table + smb_len <= 0xffffffffULL) {
        smb_pa = bump_pages((smb_len + 4095) >> 12);
        memcpy((void *)smb_pa, (void *)smb_table, smb_len);
    }

    struct handoff *h = (struct handoff *)ho_pa;
    h->magic = HO_MAGIC;
    h->version = HO_VERSION;
    h->size = sizeof(struct handoff);
    h->kernel_phys_base = base;
    h->kernel_size = kimage_size;
    h->mmap = mmap_pa;
    h->mmap_size = nd * sizeof(struct efi_desc);
    h->mmap_desc_size = sizeof(struct efi_desc);
    h->mmap_desc_version = 1;
    h->chunk_base = chunk;
    h->chunk_size = chunk_pages * PAGE;
    h->cmdline_source = CMDLINE_FILE;
    u32 cl = s2hdr.cmdline_len > CMDLINE_MAX - 1 ? CMDLINE_MAX - 1 : s2hdr.cmdline_len;
    memcpy(h->cmdline, s2hdr.cmdline, cl);
    h->cmdline_len = cl;
    h->acpi_rsdp = rsdp_addr;
    h->acpi_revision = rsdp_rev;
    h->exit_attempts = 1;
    h->smbios_table = smb_pa;
    h->smbios_len = smb_pa ? smb_len : 0;
    h->smbios_major = smb_major;
    h->smbios_minor = smb_minor;
    h->secure_boot = -1;
    h->setup_mode = -1;
    memcpy(h->fw_vendor, "BIOS (Pomelo stage 2)", 22);

    say("setting the video mode (the text console ends here)");
    const char *v = vbe_setup();
    if (fb.base) h->fb = fb;
    puts("pomelo-bios: video: ");
    puts(v);
    putc('\n');
    say("entering long mode");
    enter_long(pml4, (u32)kentry, (u32)(kentry >> 32), ho_pa, gdtr);
}
