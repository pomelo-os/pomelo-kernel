//! Test runner: `rv32emu harness.elf <test index>`; exit 0 = pass, 1 = panic, 2 = no such test.
#![no_std]
#![no_main]
extern crate alloc;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::fmt::Write;

mod tests;

core::arch::global_asm!(
    ".section .text._start,\"ax\"",
    ".globl _start",
    "_start:",
    "call rust_main",
    "1: j 1b",
);

fn putc(c: u8) {
    unsafe { core::arch::asm!("ecall", in("a7") 1, in("a0") c as usize) };
}
fn exit(code: usize) -> ! {
    unsafe { core::arch::asm!("ecall", in("a7") 0, in("a0") code, options(noreturn)) }
}
struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        s.bytes().for_each(putc);
        Ok(())
    }
}

// Bump allocator (frees only the most recent block); enough for one short test per process.
const HEAP: usize = 12 << 20;
struct Bump(UnsafeCell<([u8; HEAP], usize)>);
unsafe impl Sync for Bump {}
#[global_allocator]
static A: Bump = Bump(UnsafeCell::new(([0; HEAP], 0)));
unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let s = unsafe { &mut *self.0.get() };
        let start = (s.1 + l.align() - 1) & !(l.align() - 1);
        match start.checked_add(l.size()) {
            Some(end) if end <= HEAP => {
                s.1 = end;
                unsafe { s.0.as_mut_ptr().add(start) }
            }
            _ => core::ptr::null_mut(),
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let s = unsafe { &mut *self.0.get() };
        if p as usize + l.size() == s.0.as_ptr() as usize + s.1 {
            s.1 = p as usize - s.0.as_ptr() as usize;
        }
    }
}

#[panic_handler]
fn panic(i: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Out, "PANIC: {}", i);
    exit(1)
}

#[unsafe(no_mangle)]
extern "C" fn rust_main(idx: usize) -> ! {
    let all = tests::all();
    match all.get(idx) {
        None => exit(2),
        Some((name, f)) => {
            let _ = write!(Out, "{name} ... ");
            f();
            let _ = writeln!(Out, "ok");
            exit(0)
        }
    }
}
