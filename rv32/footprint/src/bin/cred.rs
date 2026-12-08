#![no_std]
#![no_main]
extern crate alloc;
#[path = "../rt.rs"]
mod rt;
use core::hint::black_box as bb;
static T: cred_core::acct::Table = cred_core::acct::Table::new();
#[unsafe(no_mangle)]
extern "C" fn fp_main() {
    bb(T.charge(bb(5), cred_core::acct::Kind::Proc, 10));
    T.uncharge(bb(5), cred_core::acct::Kind::Proc, 1);
    bb(T.count(bb(5), cred_core::acct::Kind::Proc));
}
