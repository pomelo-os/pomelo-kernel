#![no_std]
#![no_main]
extern crate alloc;
#[path = "../rt.rs"]
mod rt;
use core::hint::black_box as bb;
#[unsafe(no_mangle)]
extern "C" fn fp_main() { let v = alloc::vec![bb(1u8)]; bb(v); }
