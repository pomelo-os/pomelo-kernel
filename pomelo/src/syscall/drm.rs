// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `ioctl` glue for DRM and evdev files: gives the drivers access to the
//! caller's memory and descriptor table without exposing `Process`.

use super::*;
use crate::drivers::drm::{self, DmaBuf, DrmFile, ioctl::Ctx};
use crate::fs::File;

struct UserCtx<'a>(&'a Process);

impl Ctx for UserCtx<'_> {
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), Errno> {
        uread(self.0, addr, out)
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        uwrite(self.0, addr, data)
    }
    fn install(&self, f: Arc<File>, cloexec: bool) -> Result<u32, Errno> {
        let fd = self.0.files.lock().install(f, cloexec, 0)?;
        u32::try_from(fd).map_err(|_| EMFILE)
    }
    fn file(&self, fd: u32) -> Result<Arc<File>, Errno> {
        file(self.0, fd as u64)
    }
}

/// `Some(result)` if `f` is a DRM node, a dma-buf or an input device.
pub fn ioctl(p: &Process, f: &Arc<File>, request: u64, arg: u64) -> Option<SysResult> {
    let req = request as u32;
    if let Some(d) = f.as_object::<DrmFile>() {
        return Some(drm::ioctl::ioctl(d, &UserCtx(p), req, arg));
    }
    if f.as_object::<DmaBuf>().is_some() {
        // DMA_BUF_IOCTL_SYNC and DMA_BUF_SET_NAME: memory is coherent, nothing to do.
        if let Some(r) = drm::sync::dmabuf_ioctl(&UserCtx(p), req, arg) {
            return Some(r);
        }
        return Some(match req {
            0x4008_6200 | 0x4008_6201 | 0x4004_6201 => Ok(0),
            _ => Err(ENOTTY),
        });
    }
    if let Some(sf) = f.as_object::<drm::sync::SyncFile>() {
        return Some(drm::sync::sync_file_ioctl(sf, &UserCtx(p), req, arg));
    }
    if let Some(i) = f.as_object::<crate::drivers::input::EvdevFile>() {
        return Some(crate::drivers::input::ioctl(i, f.flags(), &UserCtx(p), req, arg));
    }
    if let Some(u) = f.as_object::<crate::drivers::uinput::UinputFile>() {
        return Some(crate::drivers::uinput::ioctl(u, &UserCtx(p), req, arg));
    }
    None
}
