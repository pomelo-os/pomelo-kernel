// shared tiny runtime: _start, a bump allocator over a static arena (the arena is subtracted from the reported bss), panic = abort
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
core::arch::global_asm!(".section .text._start,\"ax\"", ".globl _start", "_start:", "call fp_main", "1: j 1b");
pub struct A(UnsafeCell<usize>);
unsafe impl Sync for A {}
#[unsafe(link_section = ".arena")]
static mut ARENA: [u8; 1 << 21] = [0; 1 << 21];
unsafe impl GlobalAlloc for A {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { &mut *self.0.get() };
        let s = (*p + l.align() - 1) & !(l.align() - 1);
        if s + l.size() > (1 << 21) { return core::ptr::null_mut(); }
        *p = s + l.size();
        unsafe { (&raw mut ARENA as *mut u8).add(s) }
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
#[global_allocator]
static G: A = A(UnsafeCell::new(0));
#[panic_handler]
fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
