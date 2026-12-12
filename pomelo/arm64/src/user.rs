// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Phase 2 boot: file system, scheduler on every CPU, pid 1.

use crate::fs;
use crate::mm::paging::phys_to_virt;
use crate::mm::uvm;
use crate::platform::Platform;
use crate::sched;
use crate::task::{self, Task};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// A secondary CPU that finished its own bring-up joins the scheduler once user mode is live.
pub fn secondary_join(cpu: usize) -> ! {
    uvm::init_cpu();
    sched::kernel_mm_switch();
    let idle = Task::new_idle(cpu, &task::kernel_process());
    sched::init_cpu(idle);
    sched::idle_loop()
}

/// Called by the boot CPU after the self-test when the boot loader gave us an initramfs.  Never returns.
pub fn boot(platform: &Platform) -> ! {
    crate::time::init();
    let initrd = platform.initrd.expect("boot() needs an initrd");
    let root = fs::init_root();
    let data = unsafe { core::slice::from_raw_parts(phys_to_virt(initrd.start) as *const u8, initrd.len as usize) };
    match fs::cpio::unpack(&root, data) {
        Ok((n, bytes)) => crate::println!("fs: initramfs unpacked: {} entries, {} bytes of file data", n, bytes),
        Err(e) => {
            crate::println!("fs: initramfs: {}", e);
            crate::psci::system_off();
        }
    }
    if let Some(n) = crate::drivers::probe(platform) {
        crate::println!("drivers: {}", n);
    }
    crate::drm::init();
    crate::drivers::gpu_selftest::boot_args(&crate::platform::CMDLINE.lock());
    crate::netstack::init();
    fs::dev::populate(&root);
    fs::procfs::mount_proc(&root);
    fs::procfs::mount_sys(&root);

    uvm::init_cpu();
    crate::kprot::boot_test(); // arm64.hardening_test
    sched::kernel_mm_switch();
    let idle = Task::new_idle(0, &task::kernel_process());
    sched::init_cpu(idle);
    if let Some(n) = platform.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix("arm64.net_loss=")) {
        crate::inet::LOSS.store(n.parse().unwrap_or(0), Ordering::Relaxed);
    }
    if platform.has_arg("arm64.log_faults") {
        crate::trap::LOG_FAULTS.store(true, Ordering::Relaxed);
    }
    if platform.has_arg("arm64.watchdog") {
        sched::WATCHDOG.store(true, Ordering::Relaxed);
    }
    if platform.has_arg("arm64.log_unimpl") {
        crate::syscall::LOG_UNIMPLEMENTED.store(true, Ordering::Relaxed);
    }

    // init=/path and everything after `--` becomes its argument vector.
    let args = platform.bootargs();
    let mut init = String::from("/init");
    let mut argv: Vec<String> = Vec::new();
    let mut after = false;
    for w in args.split_ascii_whitespace() {
        if after {
            argv.push(String::from(w));
        } else if w == "--" {
            after = true;
        } else if let Some(p) = w.strip_prefix("init=") {
            init = String::from(p);
        }
    }
    let mut full = alloc::vec![init.clone()];
    full.extend(argv);
    let refs: Vec<&str> = full.iter().map(|s| s.as_str()).collect();
    let env = ["HOME=/", "PATH=/bin:/sbin:/usr/bin:/usr/sbin", "TERM=vt100", "USER=root"];
    sched::LIVE.store(true, Ordering::Release);
    match task::spawn_init(&init, &refs, &env) {
        Ok(_) => {
            let boot_us = crate::timer::now() / (crate::timer::frequency() / 1_000_000).max(1);
            crate::println!("arm64: starting {} as pid 1 on {} cpu(s), {}.{:03} ms after the counter started", init, crate::smp::online(), boot_us / 1000, boot_us % 1000);
            crate::inet::start();
            crate::drivers::gps::start();
            crate::drivers::usb::start();
            crate::drivers::ir::start();
            crate::bluetooth::start();
            crate::touch::start();
        }
        Err(e) => {
            crate::println!("arm64: cannot start init: errno {}", e.0);
            crate::psci::system_off();
        }
    }
    sched::idle_loop()
}
