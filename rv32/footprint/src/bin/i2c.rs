#![no_std]
#![no_main]
extern crate alloc;
#[path = "../rt.rs"]
mod rt;
use core::hint::black_box as bb;
use i2c_core::*;
struct B;
impl I2cBus for B {
    fn transfer(&mut self, m: &mut [Msg]) -> Result<(), I2cError> { validate(m) }
    fn speed_hz(&self) -> u32 { 100_000 }
    fn name(&self) -> &str { "b" }
}
#[unsafe(no_mangle)]
extern "C" fn fp_main() {
    let mut d = [0u8; 34];
    bb(smbus::smbus_xfer(&mut B, 0x50, false, bb(1), 3, bb(5), &mut d));
}
