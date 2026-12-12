// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Pomelo OS, 32-bit ARM port, phase 0 (docs/ARM32.md): boots a Raspberry Pi 1 / Zero class board (BCM2835, ARM1176JZF-S, ARMv6).
//!
//! What it does: start-up code, serial console (PL011 on GPIO 14/15) and an HDMI text console (the firmware's frame buffer, 640x480),
//! mailbox property calls (board revision, ARM memory, UART clock, frame buffer), the 1 MHz system timer, exception vectors (undefined
//! instruction and data abort are survivable), the MMU with 1 MiB sections and caches (identity map of RAM, device mapping of the
//! peripherals and the frame buffer, one aliased section as a test).  At the end it halts with the output left on the screen.
//! Progress is also shown on the activity LED (blink codes) for the case of no serial adapter and no picture.
//! What it does not do: processes, a heap, interrupts, a file system, user mode, SMP (the chip has one core).
//!
//! Exercised under QEMU `raspi1ap` only; never on silicon.  Register addresses and sequences come from the BCM2835 peripherals manual
//! and the ARM1176 technical reference manual as remembered, and from the same Linux driver knowledge as the arm64 port.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

/// ARM-visible physical base of the peripherals (BCM2835: 0x2000_0000; the Pi 2 and later use 0x3f00_0000 or 0xfe00_0000).
const PERI: u32 = 0x2000_0000;
const GPIO: u32 = PERI + 0x20_0000;
const UART: u32 = PERI + 0x20_1000;
const SYST: u32 = PERI + 0x00_3000;
const MBOX: u32 = PERI + 0x00_b880;

#[inline(always)]
fn rd(a: u32) -> u32 {
    unsafe { read_volatile(a as *const u32) }
}
#[inline(always)]
fn wr(a: u32, v: u32) {
    unsafe { write_volatile(a as *mut u32, v) }
}

global_asm!(
    r#"
    .section .text.boot, "ax"
    .arm
    .global _start
_start:
    mov r4, r0              @ firmware: r0 = 0, r1 = machine type, r2 = ATAGS or device tree
    mov r5, r1
    mov r6, r2
    cpsid if, #19           @ supervisor mode, interrupts off
    ldr sp, =__stack_top
    ldr r0, =__bss_start
    ldr r1, =__bss_end
    mov r2, #0
1:  cmp r0, r1
    strlo r2, [r0], #4
    blo 1b
    mov r0, r4
    mov r1, r5
    mov r2, r6
    bl kmain
2:  mcr p15, 0, r0, c7, c0, 4   @ wait for interrupt (ARMv6 form)
    b 2b

    @ Exception vectors: copied to address 0 (low vectors) by `install_vectors`.  The jump table follows the eight slots.
    .section .text, "ax"
    .balign 32
    .global vectors_start
vectors_start:
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    ldr pc, [pc, #24]
    .word _start
    .word undef_h
    .word other_h
    .word pabt_h
    .word dabt_h
    .word other_h
    .word other_h
    .word other_h
vectors_end:

undef_h:                    @ lr = the instruction after the undefined one
    push {{r0-r3, r12, lr}}
    mov r0, lr
    bl on_undef
    pop {{r0-r3, r12, lr}}
    movs pc, lr

dabt_h:                     @ lr = faulting instruction + 8; return to the one after it
    push {{r0-r3, r12, lr}}
    mov r0, lr
    bl on_dabt
    pop {{r0-r3, r12, lr}}
    subs pc, lr, #4

pabt_h:
    mov r0, lr
    mov r1, #1
    b on_fatal

other_h:
    mov r0, lr
    mov r1, #2
    b on_fatal
"#
);

unsafe extern "C" {
    static vectors_start: u8;
    static vectors_end: u8;
    static __und_stack_top: u8;
    static __abt_stack_top: u8;
}


static FONT: &[u8; 4096] = include_bytes!("font8x16.bin"); // 256 glyphs x 16 rows, Latin-1 (same file as the x86 kernel's text console)

#[repr(C, align(16))]
struct FbMsg([u32; 32]);
static mut FBMSG: FbMsg = FbMsg([0; 32]);

/// Frame buffer text console: the firmware's frame buffer, 32 bits per pixel, 8x16 glyphs.
struct Fb {
    on: bool,
    base: u32,
    size: u32,
    pitch: u32,
    cols: u32,
    rows: u32,
    col: u32,
    row: u32,
}
static mut FB: Fb = Fb { on: false, base: 0, size: 0, pitch: 0, cols: 0, rows: 0, col: 0, row: 0 };

fn fb() -> &'static mut Fb {
    unsafe { &mut *addr_of_mut!(FB) }
}

/// Ask the firmware for a `w` x `h`, 32-bit frame buffer (one property message with six tags).  Needs no MMU: the caller maps it.
fn fb_init(w: u32, h: u32) -> bool {
    let m = unsafe { &mut (*addr_of_mut!(FBMSG)).0 };
    let msg: [u32; 26] = [
        26 * 4, 0,
        0x0004_8003, 8, 0, w, h, // physical size
        0x0004_8004, 8, 0, w, h, // virtual size
        0x0004_8005, 4, 0, 32, // depth
        0x0004_0001, 8, 0, 16, 0, // allocate: alignment in, address and size out
        0x0004_0008, 4, 0, 0, // pitch
        0,
    ];
    *m = [0; 32];
    m[..26].copy_from_slice(&msg);
    if !mbox_call(m.as_mut_ptr()) || unsafe { read_volatile(&m[1]) } != 0x8000_0000 {
        return false;
    }
    let (addr, size, pitch) = unsafe { (read_volatile(&m[19]), read_volatile(&m[20]), read_volatile(&m[24])) };
    let phys = addr & 0x3fff_ffff; // bus address -> ARM physical
    if addr == 0 || size == 0 || pitch == 0 || unsafe { read_volatile(&m[18]) } & 0x8000_0000 == 0 {
        return false;
    }
    let f = fb();
    *f = Fb { on: true, base: phys, size, pitch, cols: w / 8, rows: h / 16, col: 0, row: 0 };
    fb_clear();
    true
}

fn fb_clear() {
    let f = fb();
    for y in 0..f.rows * 16 {
        for x in 0..f.cols * 8 {
            unsafe { write_volatile((f.base + y * f.pitch + x * 4) as *mut u32, 0x0000_0000) }
        }
    }
    f.col = 0;
    f.row = 0;
}

fn fb_glyph(col: u32, row: u32, ch: u8) {
    let f = fb();
    for gy in 0..16u32 {
        let bits = FONT[ch as usize * 16 + gy as usize];
        for gx in 0..8u32 {
            let on = bits & (0x80 >> gx) != 0;
            let px = if on { 0x00ff_ffff } else { 0x0000_0000 };
            unsafe { write_volatile((f.base + (row * 16 + gy) * f.pitch + (col * 8 + gx) * 4) as *mut u32, px) }
        }
    }
}

fn fb_putc(ch: u8) {
    let f = fb();
    if !f.on {
        return;
    }
    match ch {
        b'\r' => f.col = 0,
        b'\n' => {
            f.col = 0;
            f.row += 1;
        }
        _ => {
            if f.col >= f.cols {
                f.col = 0;
                f.row += 1;
            }
            if f.row >= f.rows {
                fb_clear();
            }
            fb_glyph(f.col, f.row, ch);
            f.col += 1;
        }
    }
    if f.row >= f.rows {
        fb_clear();
    }
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                uart_putc(b'\r');
            }
            uart_putc(b);
            fb_putc(b);
        }
        Ok(())
    }
}

macro_rules! println {
    ($($a:tt)*) => {{ let _ = writeln!(Out, $($a)*); }};
}

fn uart_putc(c: u8) {
    while rd(UART + 0x18) & (1 << 5) != 0 {} // TXFF
    wr(UART, c as u32);
}

fn delay(n: u32) {
    for _ in 0..n {
        unsafe { asm!("nop") }
    }
}

/// PL011 on GPIO 14 (TX) / 15 (RX), alternate function 0, 8N1, FIFOs on.
fn uart_init(ibrd: u32, fbrd: u32) {
    wr(UART + 0x30, 0); // CR: off
    let mut sel = rd(GPIO + 0x04); // GPFSEL1: pins 10..19, three bits each
    sel &= !((7 << 12) | (7 << 15));
    sel |= (4 << 12) | (4 << 15); // ALT0
    wr(GPIO + 0x04, sel);
    wr(GPIO + 0x94, 0); // GPPUD: no pull
    delay(150);
    wr(GPIO + 0x98, (1 << 14) | (1 << 15));
    delay(150);
    wr(GPIO + 0x98, 0);
    wr(UART + 0x44, 0x7ff); // ICR: clear all
    wr(UART + 0x24, ibrd);
    wr(UART + 0x28, fbrd);
    wr(UART + 0x2c, 0x70); // LCRH: 8 bits, FIFO
    wr(UART + 0x38, 0); // IMSC: no interrupts
    wr(UART + 0x30, 0x301); // CR: UARTEN | TXE | RXE
}

#[repr(C, align(16))]
struct Msg([u32; 16]);
static mut MSG: Msg = Msg([0; 16]);

/// The VideoCore sees ARM memory through four aliases of the bus address space; the property mailbox wants the uncached one
/// (0xc0000000) on the BCM2835.  QEMU accepts all of them, so the first version used the plain physical address and could not
/// tell: the three are tried in turn and the one that was answered is remembered (`MBOX_ALIAS`, printed in the log).
static MBOX_ALIAS: AtomicU32 = AtomicU32::new(0xc000_0000);
const ALIASES: [u32; 3] = [0xc000_0000, 0x4000_0000, 0x0000_0000];

/// One attempt: send the property buffer at `buf` on channel 8 with the bus alias `alias`, wait for the answer to the same buffer.
fn mbox_try(buf: *mut u32, alias: u32, wait: u32) -> bool {
    let word = ((buf as u32 & !0xf) | alias) | 8;
    let mut spin = 0u32;
    while rd(MBOX + 0x18) & 0x8000_0000 != 0 {
        spin += 1;
        if spin > 2_000_000 {
            return false;
        }
    }
    wr(MBOX + 0x20, word);
    spin = 0;
    loop {
        while rd(MBOX + 0x18) & 0x4000_0000 != 0 {
            spin += 1;
            if spin > wait {
                return false;
            }
        }
        if rd(MBOX) == word {
            return true; // other words (an answer to an earlier attempt) are skipped
        }
    }
}

fn mbox_call(buf: *mut u32) -> bool {
    let first = MBOX_ALIAS.load(Ordering::Relaxed);
    if mbox_try(buf, first, 3_000_000) {
        return true;
    }
    for a in ALIASES {
        if a != first && mbox_try(buf, a, 3_000_000) {
            MBOX_ALIAS.store(a, Ordering::Relaxed);
            return true;
        }
    }
    false
}

/// One mailbox property call with a single tag.  `req` are the request words, `resp` how many words the answer has.
/// Returns the first two value words of the answer, or None when the firmware did not answer.
fn prop(tag: u32, req: &[u32], resp: usize) -> Option<[u32; 2]> {
    let n = req.len().max(resp);
    let m = unsafe { &mut *addr_of_mut!(MSG) };
    m.0 = [0; 16];
    m.0[0] = ((6 + n) * 4) as u32;
    m.0[2] = tag;
    m.0[3] = (n * 4) as u32;
    for (i, v) in req.iter().enumerate() {
        m.0[5 + i] = *v;
    }
    if !mbox_call(m as *mut Msg as *mut u32) {
        return None;
    }
    let m = unsafe { &*addr_of_mut!(MSG) };
    let ok = unsafe { read_volatile(&m.0[1]) } == 0x8000_0000 && unsafe { read_volatile(&m.0[4]) } & 0x8000_0000 != 0;
    if ok { Some([unsafe { read_volatile(&m.0[5]) }, unsafe { read_volatile(&m.0[6]) }]) } else { None }
}

fn micros() -> u32 {
    rd(SYST + 0x04) // CLO: low 32 bits of the 1 MHz counter
}


/// The activity LED as a progress indicator when there is neither a serial adapter nor a screen: GPIO16 (Pi 1 B) and GPIO47 (A+, B+, Zero)
/// are both driven, in the same direction, so it blinks whatever the polarity of the board.
fn led_init() {
    let mut s = rd(GPIO + 0x04); // GPFSEL1, pin 16 in bits 18..20
    s = (s & !(7 << 18)) | (1 << 18);
    wr(GPIO + 0x04, s);
    let mut s4 = rd(GPIO + 0x10); // GPFSEL4, pin 47 in bits 21..23
    s4 = (s4 & !(7 << 21)) | (1 << 21);
    wr(GPIO + 0x10, s4);
}

fn led(on: bool) {
    if on {
        wr(GPIO + 0x1c, 1 << 16);
        wr(GPIO + 0x20, 1 << 15);
    } else {
        wr(GPIO + 0x28, 1 << 16);
        wr(GPIO + 0x2c, 1 << 15);
    }
}

fn wait_us(us: u32) {
    let t = micros();
    while micros().wrapping_sub(t) < us {}
}

/// `n` short blinks, then a pause: a progress code (see docs/ARM32-PI1-SD.md).
fn led_code(n: u32) {
    for _ in 0..n {
        led(true);
        wait_us(100_000);
        led(false);
        wait_us(100_000);
    }
    wait_us(600_000);
}

/// Stop for good, with the last output left on the screen and the serial port.  The LED blinks slowly (1 Hz) when all went well and fast (5 Hz) when not.
fn halt(ok: bool) -> ! {
    let half = if ok { 500_000 } else { 100_000 };
    loop {
        led(true);
        wait_us(half);
        led(false);
        wait_us(half);
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    println!("PANIC: {}", info);
    halt(false)
}

static UNDEF_COUNT: AtomicU32 = AtomicU32::new(0);
static UNDEF_LR: AtomicU32 = AtomicU32::new(0);
static DABT_COUNT: AtomicU32 = AtomicU32::new(0);
static DABT_DFSR: AtomicU32 = AtomicU32::new(0);
static DABT_DFAR: AtomicU32 = AtomicU32::new(0);

#[unsafe(no_mangle)]
extern "C" fn on_undef(lr: u32) {
    UNDEF_LR.store(lr, Ordering::Relaxed);
    UNDEF_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn on_dabt(_lr: u32) {
    let (dfsr, dfar): (u32, u32);
    unsafe {
        asm!("mrc p15, 0, {0}, c5, c0, 0", out(reg) dfsr);
        asm!("mrc p15, 0, {0}, c6, c0, 0", out(reg) dfar);
    }
    DABT_DFSR.store(dfsr, Ordering::Relaxed);
    DABT_DFAR.store(dfar, Ordering::Relaxed);
    DABT_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn on_fatal(lr: u32, kind: u32) -> ! {
    println!("FATAL exception ({}) at lr={:#x}", if kind == 1 { "prefetch abort" } else { "unexpected" }, lr);
    halt(false)
}

/// Copy the vector table to address 0 and give the undefined and abort modes their stacks.
fn install_vectors() {
    unsafe {
        let src = &raw const vectors_start as *const u32;
        let words = (&raw const vectors_end as usize - src as usize) / 4;
        for i in 0..words {
            write_volatile((i * 4) as *mut u32, read_volatile(src.add(i)));
        }
        let und = &raw const __und_stack_top as u32;
        let abt = &raw const __abt_stack_top as u32;
        asm!(
            "cps #27",           // undefined mode
            "mov sp, {und}",
            "cps #23",           // abort mode
            "mov sp, {abt}",
            "cps #19",           // back to supervisor
            und = in(reg) und,
            abt = in(reg) abt,
        );
    }
}

#[repr(C, align(16384))]
struct L1([u32; 4096]);
static mut TABLE: L1 = L1([0; 4096]);

const ALIAS_VA: u32 = 0xc000_0000;
const ALIAS_PA: u32 = 0x0020_0000;

/// Identity-map `ram_mb` MiB of RAM (write-back cached), the 16 MiB of peripherals and the frame buffer (shared device), and one section aliased at
/// `ALIAS_VA`; then turn on the MMU, the caches and branch prediction.  ARMv6 page-table format (SCTLR.XP): AP = 0b011 is full access.
fn mmu_enable(ram_mb: u32, fb: Option<(u32, u32)>) {
    let t = unsafe { &mut (*addr_of_mut!(TABLE)).0 };
    for mb in 0..ram_mb.min(512) {
        t[mb as usize] = (mb << 20) | 0xc0e; // section, C | B, AP full
    }
    for mb in (PERI >> 20)..((PERI >> 20) + 16) {
        t[mb as usize] = (mb << 20) | 0xc06; // section, B (shared device), AP full
    }
    if let Some((base, size)) = fb {
        for mb in (base >> 20)..=((base + size - 1) >> 20) {
            t[mb as usize] = (mb << 20) | 0xc06; // the frame buffer sits in the GPU's memory: shared device, not cached
        }
    }
    t[(ALIAS_VA >> 20) as usize] = (ALIAS_PA & 0xfff0_0000) | 0xc0e;
    let ttb = t.as_ptr() as u32;
    unsafe {
        asm!(
            "mcr p15, 0, {z}, c7, c7, 0",   // invalidate both caches
            "mcr p15, 0, {z}, c8, c7, 0",   // invalidate the TLBs
            "mcr p15, 0, {ttb}, c2, c0, 0", // TTBR0
            "mcr p15, 0, {z}, c2, c0, 2",   // TTBCR: use TTBR0 for everything
            "mov {t}, #1",
            "mcr p15, 0, {t}, c3, c0, 0",   // DACR: domain 0 = client
            "mcr p15, 0, {z}, c7, c10, 4",  // data synchronisation barrier
            "mrc p15, 0, {t}, c1, c0, 0",
            "orr {t}, {t}, #1",             // M: MMU
            "orr {t}, {t}, #4",             // C: data cache
            "orr {t}, {t}, #0x800",         // Z: branch prediction
            "orr {t}, {t}, #0x1000",        // I: instruction cache
            "orr {t}, {t}, #0x800000",      // XP: ARMv6 page-table format
            "mcr p15, 0, {t}, c1, c0, 0",
            "mcr p15, 0, {z}, c7, c5, 4",   // prefetch flush
            z = in(reg) 0u32,
            ttb = in(reg) ttb,
            t = out(reg) _,
        );
    }
}

fn sctlr() -> u32 {
    let v: u32;
    unsafe { asm!("mrc p15, 0, {0}, c1, c0, 0", out(reg) v) }
    v
}

struct Checks {
    run: u32,
    bad: u32,
}
impl Checks {
    fn check(&mut self, what: &str, ok: bool) {
        self.run += 1;
        if !ok {
            self.bad += 1;
        }
        println!("{} {}", if ok { "ok  " } else { "FAIL" }, what);
    }
}

#[unsafe(no_mangle)]
extern "C" fn kmain(r0: u32, r1: u32, r2: u32) -> ! {
    // The serial port first: ask the firmware for a 4 MHz UART clock (the Pi 1 firmware default is not the same on every version),
    // and fall back to the 48 MHz divisors when it does not answer.
    led_init();
    led_code(1); // stage 1: the kernel is running
    let clock_set = prop(0x0003_8002, &[2, 4_000_000, 0], 3).is_some();
    led_code(if clock_set { 2 } else { 6 }); // stage 2: the firmware answered the mailbox (2) or not (6)
    if clock_set {
        uart_init(2, 11); // 4 MHz / (16 * 115200) = 2.17
    } else {
        uart_init(26, 3); // 48 MHz
    }
    let fb_ok = fb_init(640, 480);
    led_code(if fb_ok { 3 } else { 5 }); // stage 3: the frame buffer was given (3) or not (5)
    println!();
    println!("Pomelo OS arm32 phase 0 (ARMv6, Raspberry Pi 1 class)");
    if fb_ok {
        let f = fb();
        println!("screen: frame buffer {}x{} at {:#x}, pitch {}, {} bytes (this text is on HDMI and on the serial port)", f.cols * 8, f.rows * 16, f.base, f.pitch, f.size);
    } else {
        println!("screen: the firmware gave no frame buffer (serial port only)");
    }
    println!("mailbox alias used: {:#x}", MBOX_ALIAS.load(Ordering::Relaxed));
    println!("boot: r0={:#x} r1={:#x} (machine type) r2={:#x} (tags or device tree), uart clock request {}", r0, r1, r2, if clock_set { "answered" } else { "unanswered" });
    let mut c = Checks { run: 0, bad: 0 };

    let midr: u32;
    let mode: u32;
    unsafe {
        asm!("mrc p15, 0, {0}, c0, c0, 0", out(reg) midr);
        asm!("mrs {0}, cpsr", out(reg) mode);
    }
    println!("cpu: MIDR {:#010x}, CPSR {:#x}", midr, mode);
    c.check("CPU is an ARM1176 (part 0xb76)", (midr >> 4) & 0xfff == 0xb76 && midr >> 24 == 0x41);
    c.check("running in supervisor mode with interrupts masked", mode & 0x1f == 0x13 && mode & 0xc0 == 0xc0);

    // Boot information: device tree magic, or the ATAG list.
    let mut mem_atag = 0u32;
    if r2 != 0 {
        let first = unsafe { read_volatile(r2 as *const u32) };
        if first == 0xedfe_0dd0 {
            let total = unsafe { read_volatile((r2 + 4) as *const u32) }.swap_bytes();
            println!("boot info: device tree, {} bytes", total);
        } else if unsafe { read_volatile((r2 + 4) as *const u32) } == 0x5441_0001 {
            let mut p = r2;
            loop {
                let size = unsafe { read_volatile(p as *const u32) };
                let tag = unsafe { read_volatile((p + 4) as *const u32) };
                if tag == 0 || size == 0 {
                    break;
                }
                if tag == 0x5441_0002 {
                    mem_atag = unsafe { read_volatile((p + 8) as *const u32) };
                    println!("boot info: ATAG_MEM {} MiB at {:#x}", mem_atag >> 20, unsafe { read_volatile((p + 12) as *const u32) });
                }
                p += size * 4;
            }
        } else {
            println!("boot info: unknown ({:#x} at r2)", first);
        }
    }

    let rev = prop(0x0001_0002, &[], 1);
    let mem = prop(0x0001_0005, &[], 2);
    println!("mailbox: board revision {:?}, ARM memory {:?}", rev.map(|r| r[0]), mem.map(|m| (m[0], m[1] >> 20)));
    c.check("mailbox answers the board revision and the ARM memory", rev.is_some() && mem.is_some());
    let ram = mem.map(|m| m[1]).filter(|&s| s >= (16 << 20)).unwrap_or(if mem_atag != 0 { mem_atag } else { 128 << 20 });
    c.check("memory size from the firmware agrees with the ATAG list (when there is one)", mem_atag == 0 || mem_atag == ram);

    let t0 = micros();
    let mut spin = 0u32;
    while micros().wrapping_sub(t0) < 10_000 && spin < 100_000_000 {
        spin += 1;
    }
    let dt = micros().wrapping_sub(t0);
    c.check("system timer: 10 ms measured with the 1 MHz counter", (10_000..11_000_000).contains(&dt) && dt < 200_000);

    install_vectors();
    unsafe { asm!(".word 0xe7f000f0", options(nomem, nostack)) }; // permanently undefined instruction
    c.check("undefined instruction: handler ran and execution continued", UNDEF_COUNT.load(Ordering::Relaxed) == 1);

    let ram_mb = (ram >> 20).min(512);
    mmu_enable(ram_mb, if fb_ok { Some((fb().base, fb().size)) } else { None });
    let s = sctlr();
    println!("mmu: SCTLR {:#010x}, {} MiB RAM mapped, peripherals at {:#x}", s, ram_mb, PERI);
    c.check("MMU, data cache, instruction cache and branch prediction are on", s & (1 | 4 | 0x800 | 0x1000) == (1 | 4 | 0x800 | 0x1000));
    println!("uart still works with the MMU on");

    unsafe {
        write_volatile(ALIAS_VA as *mut u32, 0xdead_beef);
        write_volatile((ALIAS_VA + 4) as *mut u32, 0x1234_5678);
    }
    let (a, b) = unsafe { (read_volatile(ALIAS_PA as *const u32), read_volatile((ALIAS_PA + 4) as *const u32)) };
    c.check("aliased section: a write at 0xc0000000 reads back at physical 0x200000", a == 0xdead_beef && b == 0x1234_5678);

    if fb_ok {
        // Draw one glyph in the last cell with the MMU and caches on, then count the lit pixels back.
        let f = fb();
        fb_glyph(f.cols - 1, f.rows - 1, b'#');
        let mut lit = 0u32;
        for gy in 0..16u32 {
            for gx in 0..8u32 {
                if unsafe { read_volatile((f.base + ((f.rows - 1) * 16 + gy) * f.pitch + ((f.cols - 1) * 8 + gx) * 4) as *const u32) } != 0 {
                    lit += 1;
                }
            }
        }
        let want: u32 = FONT[b'#' as usize * 16..b'#' as usize * 16 + 16].iter().map(|b| b.count_ones()).sum();
        c.check("frame buffer: a glyph drawn with the MMU on reads back with the right number of lit pixels", lit == want && lit > 0);
        fb_glyph(f.cols - 1, f.rows - 1, b' '); // wipe the test glyph
    }

    let _ = unsafe { read_volatile(0xe000_0000 as *const u32) }; // unmapped: translation fault
    let (n, fsr, far) = (DABT_COUNT.load(Ordering::Relaxed), DABT_DFSR.load(Ordering::Relaxed), DABT_DFAR.load(Ordering::Relaxed));
    println!("data abort: count {}, DFSR {:#x}, DFAR {:#x}", n, fsr, far);
    c.check("data abort on an unmapped address: right address, section translation fault (status 5)", n == 1 && far == 0xe000_0000 && fsr & 0xf == 5);

    // Timer again with the caches on: a loop that only works when the instruction cache and branch predictor behave.
    let t0 = micros();
    let mut sum = 0u32;
    for i in 0..2_000_000u32 {
        sum = sum.wrapping_add(i ^ (i >> 3));
    }
    let dt = micros().wrapping_sub(t0);
    println!("loop of 2,000,000 iterations: {} us (sum {:#x})", dt, sum);
    c.check("computation with caches on gives the right sum", sum == 0x63e31dc0);

    println!("{} checks, {} failed", c.run, c.bad);
    if c.bad == 0 {
        println!("ARM32 BOOT OK");
    } else {
        println!("ARM32 BOOT FAIL");
    }
    println!("halted: the board stays here; switch it off to stop");
    halt(c.bad == 0)
}
