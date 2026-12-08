// Minimal no_std "kernel" used only to prove the linker scripts + esp-mkimage work together.  Not part of the OS.
#![no_std]
#![no_main]
use core::panic::PanicInfo;

#[unsafe(link_section = ".flash.appdesc")]
#[used]
static APP_DESC: [u8; 256] = {
    let mut b = [0u8; 256];
    b[0] = 0x32;
    b[1] = 0x54;
    b[2] = 0xCD;
    b[3] = 0xAB;
    b
};
#[unsafe(link_section = ".data")]
#[used]
static mut COUNTER: u32 = 0x1234_5678;
#[unsafe(link_section = ".bss")]
#[used]
static mut BUF: [u8; 1024] = [0; 1024];
#[unsafe(link_section = ".rodata")]
#[used]
static MSG: [u8; 12] = *b"hello pomelo";

#[unsafe(link_section = ".iram.text")]
#[unsafe(no_mangle)]
pub extern "C" fn irq_stub() -> u32 {
    unsafe { core::ptr::read_volatile(&raw const COUNTER) }
}

#[unsafe(link_section = ".vectors")]
#[unsafe(no_mangle)]
#[used]
static VECTORS: [u32; 4] = [0; 4];

#[unsafe(link_section = ".text.init")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    unsafe {
        core::ptr::write_volatile(&raw mut BUF[0], 1);
    }
    loop {
        irq_stub();
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
