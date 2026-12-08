// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot-time self-test of the virtio-gpu 3D layer (`virtgpu.selftest` on the kernel command line).
//! Needs a device that offers VIRGL (`-device virtio-gpu-gl-device` with a GL display, or `vhost-user-gpu` with virglrenderer);
//! on a plain 2D virtio-gpu it prints `SKIP` and passes.  It checks: capsets, a context, a 3D resource with scatter-gather backing,
//! a pattern surviving TRANSFER_TO_HOST_3D / TRANSFER_FROM_HOST_3D, SUBMIT_3D with a fence, and that the device still answers after teardown.

use super::gpu::{self, Create3d, XferBox};
use crate::mm::{paging, phys};

const W: u32 = 64;
const H: u32 = 64;
const RES: u32 = 32;
const CTX: u32 = 1;

fn check(fail: &mut u32, ok: bool, what: &str) {
    if ok {
        crate::println!("virtgpu-selftest: ok   {}", what);
    } else {
        crate::println!("virtgpu-selftest: FAIL {}", what);
        *fail += 1;
    }
}

pub fn boot_args(cmdline: &str) {
    if cmdline.split_ascii_whitespace().any(|w| w == "virtgpu.selftest") {
        run();
    }
}

fn run() {
    let Some(g) = gpu::get() else {
        crate::println!("virtgpu-selftest: SKIP no virtio-gpu device");
        return;
    };
    if !g.has_3d() {
        crate::println!("virtgpu-selftest: SKIP the device did not offer VIRGL (needs virtio-gpu-gl-device or vhost-user-gpu with virglrenderer)");
        return;
    }
    let mut fail = 0u32;
    let caps = g.capsets();
    check(&mut fail, !caps.is_empty(), &alloc::format!("capsets {:?}", caps));
    let id = [1u32, 2].into_iter().find(|i| caps.iter().any(|c| c.0 == *i));
    if let Some(id) = id {
        match g.get_capset(id, 1) {
            Ok(c) => check(&mut fail, !c.is_empty(), &alloc::format!("GET_CAPSET {}: {} bytes", id, c.len())),
            Err(e) => check(&mut fail, false, &alloc::format!("GET_CAPSET {} errno {}", id, e.0)),
        }
    }
    check(&mut fail, g.get_capset(0x7fff, 1).is_err(), "unknown capset refused");
    check(&mut fail, g.ctx_create(CTX, id.unwrap_or(1), "selftest").is_ok(), "CTX_CREATE");

    let size = (W * H * 4) as usize;
    let pages = size / 4096;
    // Scatter-gather: two separate runs (not one contiguous block).
    let a = phys::alloc_contiguous(pages / 2).unwrap();
    let b = phys::alloc_contiguous(pages / 2).unwrap();
    let half = (size / 2) as u32;
    let c = Create3d { target: 2, format: 1, bind: (1 << 1) | (1 << 3), width: W, height: H, depth: 1, array_size: 1, ..Default::default() };
    check(&mut fail, g.res_create_3d(CTX, RES, &c).is_ok(), "RESOURCE_CREATE_3D");
    check(&mut fail, g.attach_backing(RES, &[(a, half), (b, half)]).is_ok(), "ATTACH_BACKING (2 runs)");
    check(&mut fail, g.ctx_attach(CTX, RES).is_ok(), "CTX_ATTACH_RESOURCE");
    let (va, vb) = (paging::phys_to_virt(a) as *mut u8, paging::phys_to_virt(b) as *mut u8);
    let pat = |i: usize| (i as u8).wrapping_mul(7).wrapping_add(3);
    for i in 0..size {
        unsafe { *(if i < size / 2 { va.add(i) } else { vb.add(i - size / 2) }) = pat(i) };
    }
    let bx = XferBox { x: 0, y: 0, z: 0, w: W, h: H, d: 1 };
    check(&mut fail, g.transfer(CTX, RES, true, &bx, 0, 0, W * 4, 0).is_ok(), "TRANSFER_TO_HOST_3D");
    let nops = [0u8; 8];
    match g.submit_3d(CTX, &nops) {
        Ok(f) => check(&mut fail, true, &alloc::format!("SUBMIT_3D fence {} completed", f)),
        Err(e) => check(&mut fail, false, &alloc::format!("SUBMIT_3D errno {}", e.0)),
    }
    check(&mut fail, g.submit_3d(CTX, &[0u8; 3]).is_err(), "SUBMIT_3D with a bad size refused");
    for i in 0..size {
        unsafe { *(if i < size / 2 { va.add(i) } else { vb.add(i - size / 2) }) = 0xee };
    }
    check(&mut fail, g.transfer(CTX, RES, false, &bx, 0, 0, W * 4, 0).is_ok(), "TRANSFER_FROM_HOST_3D");
    let mut same = true;
    for i in 0..size {
        let v = unsafe { *(if i < size / 2 { va.add(i) } else { vb.add(i - size / 2) }) };
        same &= v == pat(i);
    }
    check(&mut fail, same, "pattern survived the round trip through the host (scatter-gather backing)");
    // A big command (> one page) goes through the contiguous bounce buffer.
    check(&mut fail, g.submit_3d(CTX, &alloc::vec![0u8; 256 * 1024]).is_ok(), "SUBMIT_3D of 256 KiB");
    let _ = g.ctx_detach(CTX, RES);
    check(&mut fail, g.detach_backing(RES).is_ok(), "DETACH_BACKING");
    check(&mut fail, g.res_unref(RES).is_ok(), "RESOURCE_UNREF");
    check(&mut fail, g.ctx_destroy(CTX).is_ok(), "CTX_DESTROY");
    for i in 0..pages / 2 {
        phys::free_frame(a + i as u64 * 4096);
        phys::free_frame(b + i as u64 * 4096);
    }
    check(&mut fail, g.capsets().len() == caps.len(), "device still answers after teardown");
    if fail == 0 {
        crate::println!("virtgpu-selftest: PASSED");
    } else {
        crate::println!("virtgpu-selftest: FAILED ({} checks)", fail);
    }
}
