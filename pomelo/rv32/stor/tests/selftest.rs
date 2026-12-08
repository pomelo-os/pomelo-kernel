// SPDX-License-Identifier: GPL-2.0-only
//! The same self tests the QEMU kernel runs, on the host with a larger workload.
use pomelo_stor::ramnor::Mem;
use pomelo_stor::selftest::{Env, run_all};

struct Host(u32);
impl Env for Host {
    fn mem(&mut self, _slot: usize, len: usize) -> Mem {
        Mem::Heap(vec![0u8; len])
    }
    fn scale(&self) -> u32 {
        self.0
    }
}

#[test]
fn selftests_host_scale_1_and_4() {
    for scale in [1, 4] {
        let r = run_all(&mut Host(scale));
        for (n, ok, d) in &r {
            eprintln!("[scale {scale}] {n}: {} {d}", if *ok { "ok" } else { "FAIL" });
        }
        assert!(r.iter().all(|x| x.1), "a self test failed");
    }
}
