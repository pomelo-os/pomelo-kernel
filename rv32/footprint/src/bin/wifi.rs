#![no_std]
#![no_main]
extern crate alloc;
#[path = "../rt.rs"]
mod rt;
use core::hint::black_box as bb;
use wifi_fullmac::{driver::Wifi, mock::MockChip};
#[unsafe(no_mangle)]
extern "C" fn fp_main() {
    let mut d = Wifi::new(MockChip::new());
    let _ = d.bring_up(bb(&[0u8; 64]), bb(b"a=b\n"), None, "US");
    let _ = d.start_scan();
    let _ = d.poll();
    let _ = d.connect(bb(b"ssid"), Some("password"), None);
    let _ = d.poll();
    let _ = d.send_eth(bb(&[0u8; 60]));
    bb(d.recv_eth());
    bb(d.report());
}
