#![no_std]
#![no_main]
// Harness: decodes BENCH_FILE (baked in with include_bytes!) and reports progress to the simulator with ecall #1 (mark).
use core::arch::{asm, global_asm};

global_asm!(
    ".section .text.init,\"ax\"\n.globl _start\n_start:\n la sp, _stack_top\n call bench_main\n li a7, 93\n li a0, 0\n ecall\n1: j 1b\n"
);

static DATA: &[u8] = include_bytes!(env!("BENCH_FILE"));

fn mark(id: u32) {
    unsafe { asm!("ecall", in("a7") 1, in("a0") id) };
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { asm!("ecall", in("a7") 93, in("a0") 99) };
    loop {}
}

#[cfg(feature = "h264")]
#[unsafe(no_mangle)]
pub extern "C" fn bench_main() {
    static mut WS: [u8; 3 * 1024 * 1024] = [0; 3 * 1024 * 1024];
    #[allow(static_mut_refs)]
    let ws = unsafe { &mut WS[..] };
    let mut d = h264_dec::Decoder::new(ws);
    let mut n = 0u32;
    mark(0);
    for nal in h264_dec::AnnexB::new(DATA) {
        if d
            .decode_nal(nal, &mut |f| {
                n += 1;
                // touch the output like a consumer would (checksum a few samples)
                mark(n + (f.y[0] as u32 & 0));
            })
            .is_err()
        {
            mark(0xFFFF);
            return;
        }
    }
}

#[cfg(feature = "jpeg")]
#[unsafe(no_mangle)]
pub extern "C" fn bench_main() {
    static mut ROW: [u8; 1920 * 16 * 2] = [0; 1920 * 16 * 2];
    #[allow(static_mut_refs)]
    let row = unsafe { &mut ROW[..] };
    mark(0);
    let Ok(mut d) = jpeg_dec::Decoder::new(DATA) else {
        mark(0xFFFF);
        return;
    };
    let mut rows = 0u32;
    loop {
        match d.next_rows(jpeg_dec::PixelFormat::Rgb565, row) {
            Ok(0) => break,
            Ok(_) => {
                rows += 1;
                mark(rows);
            }
            Err(_) => {
                mark(0xFFFF);
                return;
            }
        }
    }
}
