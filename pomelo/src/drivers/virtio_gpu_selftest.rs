// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot-time self-test of the virtio-gpu 3D interface (`virtgpu.selftest` on the kernel command line).
//!
//! Needs a device that offers VIRGL: `-device virtio-gpu-gl-pci` with a GL display
//! (`-display egl-headless`, which needs a readable `/dev/dri/renderD*` on the host).  Without one the
//! test prints `SKIP <reason>` and passes: a plain `virtio-gpu-pci` has no 3D to test.
//!
//! It goes through the same [`Gpu3d`] interface the ioctls use: rendering context, capability set,
//! a 3D resource, a transfer to the host and back (the data must survive the round trip), a
//! `SUBMIT_3D` of a trivial virgl command stream and the wait on its fence.

use super::drm::modes::Mode;
use super::drm::virtgpu::BlobArgs;
use super::drm::{self, virtgpu::{Create3d, XferBox}, Rect, Scanout, FOURCC_XRGB8888};
use alloc::vec::Vec;

/// A file id no real open file can have.
const FILE: u64 = u64::MAX - 7;
const W: u32 = 64;
const H: u32 = 64;

struct Report {
    fail: u32,
}

impl Report {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            println!("virtgpu-selftest: ok   {}", what);
        } else {
            println!("virtgpu-selftest: FAIL {}", what);
            self.fail += 1;
        }
    }
}

pub fn boot_args(cmdline: &str) {
    let has = |w: &str| cmdline.split_ascii_whitespace().any(|a| a == w);
    if has("virtgpu.selftest") {
        let mut rep = Report { fail: 0 };
        run(&mut rep);
        if rep.fail > 0 {
            println!("virtgpu-selftest: FAILED");
        }
    }
    // `virtgpu.blobscan`: SET_SCANOUT_BLOB with guest-memory blobs (needs `-device virtio-gpu-pci,blob=true`, no virgl); a host harness
    // (tools/gpu3d-blob-test.py) takes a screendump at every "SHOT" line and compares pixels.
    if has("virtgpu.blobscan") {
        let mut rep = Report { fail: 0 };
        blobscan(&mut rep);
        if rep.fail > 0 {
            println!("virtgpu-selftest: FAILED");
        }
    }
}

/// Fill the 320x200 XRGB8888 buffer with: red on the left half, green on the right half, a blue 16x16 square at (8,8).
fn paint(gem: &drm::Gem, w: u32, h: u32, key: u32) {
    let mut row = alloc::vec![0u8; (w * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let c: u32 = if (8..24).contains(&x) && (8..24).contains(&y) {
                0x0000_00ff
            } else if x < w / 2 {
                0x00ff_0000 ^ key
            } else {
                0x0000_ff00 ^ key
            };
            row[(x * 4) as usize..(x * 4 + 4) as usize].copy_from_slice(&c.to_le_bytes());
        }
        gem.write(y as u64 * (w * 4) as u64, &row);
    }
}

fn blobscan(rep: &mut Report) {
    let Some((minor, drv, _)) = drm::cards().into_iter().find(|c| c.1.info().name == "virtio_gpu") else {
        println!("virtgpu-selftest: SKIP no virtio-gpu device");
        return;
    };
    let Some(gpu) = drv.gpu3d() else {
        println!("virtgpu-selftest: SKIP blobscan: the device offers neither VIRGL nor RESOURCE_BLOB (needs -device virtio-gpu-pci,blob=true)");
        return;
    };
    if gpu.param(3) != Some(1) {
        println!("virtgpu-selftest: SKIP blobscan: no RESOURCE_BLOB");
        return;
    }
    let Some(dev) = drm::device(minor) else { return };
    println!("virtgpu-selftest: blobscan on card{}", minor);
    let (w, h) = (320u32, 200u32);
    let size = (w * h * 4) as u64;
    // A contiguous buffer, then one built from 2-page runs with spacer pages (scatter-gather entries in CREATE_BLOB).
    for (label, run) in [("contiguous", 0usize), ("fragmented", 2)] {
        drm::SG_RUN_PAGES.store(run, core::sync::atomic::Ordering::Relaxed);
        let gem = dev.create_gem(w, h, 32, w * 4, size);
        drm::SG_RUN_PAGES.store(0, core::sync::atomic::Ordering::Relaxed);
        let Ok(gem) = gem else {
            rep.check(false, &alloc::format!("{}: create buffer", label));
            continue;
        };
        rep.check(gem.is_contiguous() == (run == 0), &alloc::format!("{}: {} run(s)", label, gem.segments().len()));
        let b = BlobArgs { blob_mem: 1, blob_flags: 0, blob_id: 0, size, cmd: &[] };
        match gpu.create_blob(FILE, &gem, &b) {
            Ok(id) => {
                gem.priv_id.store(id, core::sync::atomic::Ordering::Relaxed);
                rep.check(true, &alloc::format!("{}: RESOURCE_CREATE_BLOB (guest memory) -> resource {}", label, id));
            }
            Err(e) => {
                rep.check(false, &alloc::format!("{}: RESOURCE_CREATE_BLOB (errno {})", label, e.0));
                continue;
            }
        }
        paint(&gem, w, h, if run == 0 { 0 } else { 0x0000_00 });
        let scan = Scanout { gem: gem.clone(), fourcc: FOURCC_XRGB8888, pitch: w * 4, offset: 0, src_x: 0, src_y: 0, mode: Mode::cvt(w as u16, h as u16, 60, 0) };
        rep.check(drv.set_scanout(0, Some(&scan)).is_ok(), &alloc::format!("{}: SET_SCANOUT_BLOB accepted", label));
        rep.check(drv.flush(0, &scan, Rect { x: 0, y: 0, w, h }).is_ok(), &alloc::format!("{}: RESOURCE_FLUSH accepted", label));
        // The host harness reads this line: pixel (x,y) = colour, taken from the screendump while we wait.
        println!("virtgpu-selftest: SHOT blobscan-{} size {}x{} red(100,100) green(250,100) blue(16,16)", label, w, h);
        let t0 = crate::arch::pic::now_ns();
        while crate::arch::pic::now_ns() - t0 < 1_500_000_000 {
            core::hint::spin_loop();
        }
        let _ = drv.set_scanout(0, None);
        drv.file_closed(FILE);
        drop(scan);
        drop(gem);
    }
    if rep.fail == 0 {
        println!("virtgpu-selftest: PASSED");
    }
}

fn run(rep: &mut Report) {
    let Some((minor, drv, _)) = drm::cards().into_iter().find(|c| c.1.info().name == "virtio_gpu") else {
        println!("virtgpu-selftest: SKIP no virtio-gpu device");
        return;
    };
    let Some(gpu) = drv.gpu3d() else {
        println!("virtgpu-selftest: SKIP the device did not offer VIRGL/RESOURCE_BLOB (needs -device virtio-gpu-gl-pci with -display egl-headless)");
        return;
    };
    let Some(dev) = drm::device(minor) else {
        println!("virtgpu-selftest: SKIP card{} vanished", minor);
        return;
    };
    println!("virtgpu-selftest: running on card{}", minor);

    rep.check(gpu.param(1) == Some(1) || gpu.param(3) == Some(1), "GETPARAM: 3D features or blob offered");
    let mask = gpu.param(7).unwrap_or(0);
    println!("virtgpu-selftest: capset mask {:#x}, context_init {:?}, host-visible {:?}", mask, gpu.param(6), gpu.param(4));
    rep.check(gpu.param(0xff).is_none(), "GETPARAM: unknown parameter refused");

    // Capability set 1 (VIRGL) or 2 (VIRGL2), whichever the host has.
    let cap_id = [1u32, 2].into_iter().find(|id| mask & (1 << id) != 0);
    if let Some(id) = cap_id {
        match gpu.capset(id, 1, 4096) {
            Ok(c) => rep.check(!c.is_empty(), &alloc::format!("GET_CAPSET {}: {} bytes", id, c.len())),
            Err(e) => rep.check(false, &alloc::format!("GET_CAPSET {} failed (errno {})", id, e.0)),
        }
    }
    rep.check(gpu.capset(0x7fff, 1, 16).is_err(), "GET_CAPS: unknown capset refused");

    if gpu.param(6) == Some(1) {
        let id = cap_id.unwrap_or(1);
        rep.check(gpu.ctx_init(FILE, id, 0).is_ok(), "CONTEXT_INIT creates the context");
        rep.check(gpu.ctx_init(FILE, id, 0).is_err(), "CONTEXT_INIT twice is refused (EEXIST)");
    }

    let features_3d = gpu.param(1) == Some(1);
    if !features_3d {
        println!("virtgpu-selftest: no virgl (blob only): resource and submit tests skipped");
        drv.file_closed(FILE);
        return;
    }

    let size = (W * H * 4) as u64;
    let gem = match dev.create_gem(W, H, 32, W * 4, size) {
        Ok(g) => g,
        Err(e) => {
            rep.check(false, &alloc::format!("create buffer (errno {})", e.0));
            return;
        }
    };
    // PIPE_TEXTURE_2D, VIRGL_FORMAT_B8G8R8A8_UNORM, RENDER_TARGET | SAMPLER_VIEW.
    let c = Create3d { target: 2, format: 1, bind: (1 << 1) | (1 << 3), width: W, height: H, depth: 1, array_size: 1, ..Default::default() };
    let res = gpu.create_3d(FILE, &gem, &c);
    rep.check(res.is_ok(), "RESOURCE_CREATE_3D");
    let Ok(res) = res else {
        drv.file_closed(FILE);
        return;
    };
    gem.priv_id.store(res, core::sync::atomic::Ordering::Relaxed);

    // Round trip through the host: write a pattern, transfer to the host, clobber, transfer back.
    let pat: Vec<u8> = (0..size as usize).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect();
    gem.write(0, &pat);
    let bx = XferBox { x: 0, y: 0, z: 0, w: W, h: H, d: 1 };
    rep.check(gpu.transfer(FILE, &gem, true, &bx, 0, 0, W * 4, 0).is_ok(), "TRANSFER_TO_HOST_3D");

    // A trivial virgl command stream (two NOPs) with a fence on the resource.
    let nops = [0u8; 8];
    match gpu.submit(FILE, &nops, &[gem.clone()], None) {
        Ok(fence) => {
            let mut spins = 0u64;
            let start = crate::arch::pic::now_ns();
            while !fence.is_signaled() && crate::arch::pic::now_ns() - start < 5_000_000_000 {
                gpu.reap();
                spins += 1;
                core::hint::spin_loop();
            }
            rep.check(fence.is_signaled(), &alloc::format!("SUBMIT_3D fence signalled by the device ({} polls)", spins));
        }
        Err(e) => rep.check(false, &alloc::format!("SUBMIT_3D (errno {})", e.0)),
    }

    // Per-timeline fences: two jobs of the context share a timeline and are numbered in order; the later one signalling
    // means the earlier one has too (the device completes a timeline in order).
    match (gpu.submit(FILE, &nops, &[gem.clone()], None), gpu.submit(FILE, &nops, &[gem.clone()], None)) {
        (Ok(a), Ok(b)) => {
            rep.check(a.timeline != 0 && a.timeline == b.timeline && b.seqno == a.seqno + 1, "fences of one context are ordered on one timeline");
            rep.check(gpu.timeline(FILE, None).ok() == Some(a.timeline), "timeline() names the timeline of the fences");
            let start = crate::arch::pic::now_ns();
            while !b.is_signaled() && crate::arch::pic::now_ns() - start < 5_000_000_000 {
                gpu.reap();
                core::hint::spin_loop();
            }
            rep.check(b.is_signaled() && a.is_signaled(), "later fence signalled implies the earlier one is");
        }
        _ => rep.check(false, "two SUBMIT_3D in a row"),
    }

    // RESOURCE_ASSIGN_UUID, when the device offers it.
    if gpu.param(5) == Some(1) {
        let u1 = gpu.assign_uuid(&gem);
        let u2 = gpu.assign_uuid(&gem);
        rep.check(matches!(u1, Ok(Some(u)) if u != [0u8; 16]) && u1 == u2, "RESOURCE_ASSIGN_UUID: non-zero and stable");
    } else {
        println!("virtgpu-selftest: SKIP RESOURCE_ASSIGN_UUID: the device did not offer RESOURCE_UUID");
        rep.check(matches!(gpu.assign_uuid(&gem), Ok(None)), "no RESOURCE_UUID: assign_uuid makes nothing up");
    }

    gem.write(0, &alloc::vec![0xeeu8; size as usize]);
    rep.check(gpu.transfer(FILE, &gem, false, &bx, 0, 0, W * 4, 0).is_ok(), "TRANSFER_FROM_HOST_3D");
    let mut back = alloc::vec![0u8; size as usize];
    gem.read(0, &mut back);
    rep.check(back == pat, "pattern survived the round trip through the host");

    // Scatter-gather backing: buffers made of separate runs (spacer pages between them) must round-trip through the host just like a
    // contiguous one.  64x64 in runs of 3 pages = 6 entries (fits the control buffer); 256x256 in runs of 1 page = 64 entries and
    // the second one makes the ATTACH_BACKING command bigger than the control buffer (> 1024 bytes).
    for (w, h, run) in [(64u32, 64u32, 3usize), (256, 256, 1)] {
        drm::SG_RUN_PAGES.store(run, core::sync::atomic::Ordering::Relaxed);
        let sz = (w * h * 4) as u64;
        let sg = dev.create_gem(w, h, 32, w * 4, sz);
        drm::SG_RUN_PAGES.store(0, core::sync::atomic::Ordering::Relaxed);
        let Ok(sg) = sg else {
            rep.check(false, &alloc::format!("create fragmented {}x{} buffer", w, h));
            continue;
        };
        rep.check(!sg.is_contiguous(), &alloc::format!("{}x{} buffer is {} runs of {} page(s)", w, h, sg.segments().len(), run));
        let c = Create3d { target: 2, format: 1, bind: (1 << 1) | (1 << 3), width: w, height: h, depth: 1, array_size: 1, ..Default::default() };
        match gpu.create_3d(FILE, &sg, &c) {
            Ok(r) => {
                sg.priv_id.store(r, core::sync::atomic::Ordering::Relaxed);
                let spat: Vec<u8> = (0..sz as usize).map(|i| ((i >> 3) as u8) ^ (i as u8).wrapping_mul(13)).collect();
                sg.write(0, &spat);
                let sbx = XferBox { x: 0, y: 0, z: 0, w, h, d: 1 };
                let up = gpu.transfer(FILE, &sg, true, &sbx, 0, 0, w * 4, 0);
                sg.write(0, &alloc::vec![0x5au8; sz as usize]);
                let down = gpu.transfer(FILE, &sg, false, &sbx, 0, 0, w * 4, 0);
                let mut sb = alloc::vec![0u8; sz as usize];
                sg.read(0, &mut sb);
                rep.check(up.is_ok() && down.is_ok() && sb == spat, &alloc::format!("fragmented {}x{} buffer survived the round trip through the host", w, h));
            }
            Err(e) => rep.check(false, &alloc::format!("RESOURCE_CREATE_3D of a fragmented buffer (errno {})", e.0)),
        }
        drop(sg);
    }

    // Out-of-range offset and a plain (2D) buffer are refused.
    rep.check(gpu.transfer(FILE, &gem, true, &bx, 0, size, W * 4, 0).is_err(), "transfer offset beyond the buffer refused");

    drv.file_closed(FILE);
    drop(gem);
    // Releasing the context and the resource must leave a working device.
    rep.check(gpu.param(1).is_some(), "device still answers after teardown");
    if rep.fail == 0 {
        println!("virtgpu-selftest: PASSED");
    }
}
