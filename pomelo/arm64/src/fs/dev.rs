// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! /dev: null, zero, full, random, urandom, tty, console, ttyAMA0 (the PL011).
//!
//! The console tty (fs/tty.rs has the line discipline and the pseudo terminals; /dev/ptmx, /dev/pts) is one global terminal with a small line discipline (canonical mode with echo and erase,
//! raw mode, ISIG: Ctrl-C / Ctrl-\ / Ctrl-Z signal the foreground process group, set by TIOCSCTTY / TIOCSPGRP) on top of the
//! polled PL011.  There is no receive interrupt yet: a
//! blocked reader polls the FIFO every few milliseconds.

use super::*;


#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CharDev {
    Null,
    Zero,
    Full,
    Random,
    Urandom,
    Tty,
    Console,
    TtyAma,
    /// A disk by index in `drivers::disks()`.
    Blk(u8),
    /// /dev/fb0: the virtio-gpu scanout.
    Fb,
    /// /dev/input/eventN: a virtio-input device.
    Input(u8),
    /// /dev/ptmx
    Ptmx,
    /// /dev/pts/N
    Pts(u16),
    /// /dev/mixer, /dev/dsp, /dev/snd/controlC0 (drivers/snd.rs)
    Mixer,
    Dsp,
    SndCtl,
    /// /dev/dri/cardN (render false) and renderD(128+N) (render true): the DRM layer (drm/).
    Drm(u8, bool),
    /// /dev/fuse (each open is a new connection: fs/fuse.rs).
    Fuse,
    /// /dev/gps0 (drivers/gps.rs).
    Gps,
    /// /dev/lirc0 and the infrared receiver's key device (drivers/ir.rs): each open is its own file.
    Lirc,
    IrKey,
    /// /dev/hci0: the Bluetooth HCI raw H4 stream (bluetooth/mod.rs).
    Hci,
    /// /dev/i2c-N (i2cdev.rs) and the touchscreen's /dev/input/eventN (touch.rs).
    I2c(u8),
    Touch,
}

impl CharDev {
    pub fn rdev(&self) -> u64 {
        let (maj, min) = match self {
            CharDev::Null => (1, 3),
            CharDev::Zero => (1, 5),
            CharDev::Full => (1, 7),
            CharDev::Random => (1, 8),
            CharDev::Urandom => (1, 9),
            CharDev::Tty => (5, 0),
            CharDev::Console => (5, 1),
            CharDev::TtyAma => (204, 64),
            CharDev::Blk(i) => (254, *i as u64 * 16),
            CharDev::Fb => (29, 0),
            CharDev::Input(i) => (13, 64 + *i as u64),
            CharDev::Ptmx => (5, 2),
            CharDev::Pts(n) => (136, *n as u64),
            CharDev::Mixer => (14, 0),
            CharDev::Dsp => (14, 3),
            CharDev::SndCtl => (116, 0),
            CharDev::Drm(n, render) => (226, *n as u64 + if *render { 128 } else { 0 }),
            CharDev::Fuse => (10, 229),
            CharDev::Gps => (248, 0),
            CharDev::Lirc => (248, 0),
            CharDev::IrKey => (13, 64 + crate::drivers::input::devices().len() as u64),
            CharDev::Hci => (10, 250),
            CharDev::I2c(n) => (89, *n as u64),
            CharDev::Touch => (13, 64 + crate::drivers::input::devices().len() as u64),
        };
        maj << 8 | min
    }

    pub fn open(&self) -> Result<Box<dyn FileOps>, Errno> {
        match self {
            CharDev::Fuse => return Ok(super::fuse::open_dev()),
            CharDev::Gps => return crate::drivers::gps::open(),
            CharDev::Lirc | CharDev::IrKey if !crate::cred::capable(crate::cred::Cap::SysRawio) => { // key events are keystrokes: CAP_SYS_RAWIO
                crate::audit::deny("ir-open", crate::cred::Cap::SysRawio as u64);
                return Err(EACCES);
            }
            CharDev::Lirc => return Ok(crate::drivers::ir::open_lirc()),
            CharDev::IrKey => return Ok(crate::drivers::ir::open_key()),
            CharDev::Hci => return crate::bluetooth::open_dev(),
            CharDev::I2c(n) => return crate::i2cdev::open(*n),
            CharDev::Touch => return crate::touch::open(),
            CharDev::Ptmx => return super::tty::open_master(),
            CharDev::Pts(n) => return super::tty::open_slave(*n as u32),
            CharDev::Drm(n, render) => return crate::drm::open(*n as u32, *render),
            CharDev::Dsp => {
                crate::drivers::snd::dsp_open()?;
                return Ok(Box::new(DspFile));
            }
            CharDev::Tty => {
                // the controlling terminal of the caller
                let id = crate::sched::cur().proc.ctty.load(core::sync::atomic::Ordering::Relaxed);
                if id == 0 {
                    return Err(ENXIO);
                }
                if id >= 2 {
                    return super::tty::open_slave(id - 2);
                }
            }
            _ => {}
        }
        Ok(Box::new(CharFile { dev: *self }))
    }
}

pub fn open_console(flags: u32) -> Arc<File> {
    File::new(Box::new(CharFile { dev: CharDev::Console }), flags, "/dev/console")
}

pub struct CharFile {
    dev: CharDev,
}

impl FileOps for CharFile {
    fn read(&self, f: &File, buf: &mut [u8], off: u64) -> Result<usize, Errno> {
        match self.dev {
            CharDev::Null => Ok(0),
            CharDev::Zero | CharDev::Full => {
                buf.fill(0);
                Ok(buf.len())
            }
            CharDev::Random | CharDev::Urandom => {
                crate::rng::fill(buf);
                Ok(buf.len())
            }
            CharDev::Tty | CharDev::Console | CharDev::TtyAma => super::tty::slave_read(&super::tty::CONSOLE, f, buf),
            CharDev::Ptmx | CharDev::Pts(_) | CharDev::Dsp | CharDev::Mixer | CharDev::SndCtl | CharDev::Drm(..) | CharDev::Fuse | CharDev::Gps | CharDev::Lirc | CharDev::IrKey | CharDev::Hci | CharDev::I2c(_) | CharDev::Touch => Err(EINVAL),
            CharDev::Fb => crate::fs::fbdev::read(buf, off),
            CharDev::Input(i) => crate::fs::fbdev::input_read(f, i, buf),
            CharDev::Blk(i) => {
                let d = crate::drivers::disk(i as usize).ok_or(ENODEV)?;
                let size = d.capacity_sectors() * 512;
                if off >= size {
                    return Ok(0);
                }
                let n = buf.len().min((size - off) as usize);
                crate::drivers::read_bytes(&d, off, &mut buf[..n])?;
                Ok(n)
            }
        }
    }

    fn write(&self, _f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        match self.dev {
            CharDev::Null | CharDev::Zero | CharDev::Random | CharDev::Urandom => Ok(buf.len()),
            CharDev::Full => Err(ENOSPC),
            // Raw writes destroy file systems: root only, and only to real writable storage, which are the SD / eMMC cards
            // (`mmcblk*`; the boot partitions of an eMMC are read-only inside the driver unless force_ro is cleared in
            // /proc/emmc).  virtio images, RAM- or initramfs-backed devices stay read-only here.
            CharDev::Blk(i) => {
                crate::cred::require_for(crate::cred::Cap::SysRawio, "blk-write")?;
                let d = match crate::drivers::disks().get(i as usize) {
                    Some((name, d)) if name.starts_with("mmcblk") && d.writable() => d.clone(),
                    _ => return Err(EROFS),
                };
                if !d.raw_unaligned() {
                    // eMMC: whole sectors inside the device only
                    crate::drivers::write_bytes(&d, _off, buf)?;
                    return Ok(buf.len());
                }
                let size = d.capacity_sectors() * 512;
                if _off >= size {
                    return Err(ENOSPC);
                }
                let n = buf.len().min((size - _off) as usize);
                crate::drivers::write_bytes_any(&d, _off, &buf[..n])?;
                Ok(n)
            }
            CharDev::Fb => crate::fs::fbdev::write(buf, _off),
            CharDev::Input(_) => Err(EINVAL),
            CharDev::Tty | CharDev::Console | CharDev::TtyAma => super::tty::slave_write(&super::tty::CONSOLE, _f, buf),
            CharDev::Ptmx | CharDev::Pts(_) | CharDev::Dsp | CharDev::Mixer | CharDev::SndCtl | CharDev::Drm(..) | CharDev::Fuse | CharDev::Gps | CharDev::Lirc | CharDev::IrKey | CharDev::Hci | CharDev::I2c(_) | CharDev::Touch => Err(EINVAL),
        }
    }

    fn poll(&self, _f: &File) -> u32 {
        match self.dev {
            CharDev::Tty | CharDev::Console | CharDev::TtyAma => super::tty::slave_poll(&super::tty::CONSOLE),
            CharDev::Input(i) => crate::fs::fbdev::input_poll(i),
            _ => POLLIN | POLLOUT,
        }
    }

    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        match self.dev {
            CharDev::Tty | CharDev::Console | CharDev::TtyAma => super::tty::ioctl(&super::tty::CONSOLE, false, req, arg),
            CharDev::Fb => crate::fs::fbdev::fb_ioctl(req, arg),
            CharDev::Input(i) => crate::fs::fbdev::input_ioctl(i, req, arg),
            CharDev::Mixer => crate::drivers::snd::mixer_ioctl(req, arg),
            CharDev::SndCtl => crate::drivers::snd::ctl_ioctl(req, arg),
            _ => Err(ENOTTY),
        }
    }

    fn seekable(&self) -> bool {
        matches!(self.dev, CharDev::Blk(_) | CharDev::Fb)
    }

    fn backing(&self, _f: &File) -> Option<Arc<dyn crate::mm::uvm::Backing>> {
        if matches!(self.dev, CharDev::Fb) { crate::fs::fbdev::backing() } else { None }
    }

    fn stat(&self, f: &File) -> Stat {
        let _ = f;
        if let CharDev::Blk(i) = self.dev {
            let size = crate::drivers::disk(i as usize).map_or(0, |d| d.capacity_sectors() * 512);
            return Stat { dev: 5, mode: S_IFBLK | 0o660, nlink: 1, rdev: self.dev.rdev(), size, blksize: 4096, blocks: size / 512, ..Stat::default() };
        }
        let size = if matches!(self.dev, CharDev::Fb) { crate::fs::fbdev::size() } else { 0 };
        let perm = if matches!(self.dev, CharDev::Gps | CharDev::Lirc | CharDev::IrKey | CharDev::Hci | CharDev::I2c(_) | CharDev::Touch) { 0o600 } else { 0o666 };
        Stat { dev: 5, mode: S_IFCHR | perm, nlink: 1, rdev: self.dev.rdev(), size, blksize: 1024, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "char"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// An open /dev/dsp (one at a time): PCM output through the software mixer.
pub struct DspFile;

impl FileOps for DspFile {
    fn write(&self, _f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        crate::drivers::snd::dsp_write(buf)
    }
    fn poll(&self, _f: &File) -> u32 {
        POLLOUT
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        crate::drivers::snd::dsp_ioctl(req, arg)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o666, nlink: 1, rdev: CharDev::Dsp.rdev(), blksize: 1024, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "dsp"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Drop for DspFile {
    fn drop(&mut self) {
        crate::drivers::snd::dsp_close();
    }
}

pub fn is_tty(f: &File) -> bool {
    f.ops.as_any().downcast_ref::<CharFile>().is_some_and(|c| matches!(c.dev, CharDev::Tty | CharDev::Console | CharDev::TtyAma))
}

/// Build /dev under `root`.
pub fn populate(root: &Arc<Inode>) {
    let devd = match root.child("dev") {
        Ok(Some(d)) => d,
        _ => {
            let d = Inode::new_dir(0o755);
            let _ = root.add_child("dev", d.clone());
            d
        }
    };
    for (name, d) in [
        ("null", CharDev::Null),
        ("zero", CharDev::Zero),
        ("full", CharDev::Full),
        ("random", CharDev::Random),
        ("urandom", CharDev::Urandom),
        ("tty", CharDev::Tty),
        ("console", CharDev::Console),
        ("ttyAMA0", CharDev::TtyAma),
        ("ptmx", CharDev::Ptmx),
        ("fuse", CharDev::Fuse),
    ] {
        let i = Inode::new(Kind::Char(d), S_IFCHR | 0o666, 5);
        let _ = devd.add_child(name, i);
    }
    let _ = devd.add_child("pts", Inode::new(Kind::DynDir(Box::new(super::tty::PtsDir)), S_IFDIR | 0o755, 5));
    let drm = crate::drm::devices();
    if !drm.is_empty() {
        let d = Inode::new_dir(0o755);
        let _ = devd.add_child("dri", d.clone());
        for dev in drm {
            let n = dev.minor as u8;
            let _ = d.add_child(&alloc::format!("card{n}"), Inode::new(Kind::Char(CharDev::Drm(n, false)), S_IFCHR | 0o666, 5));
            let _ = d.add_child(&alloc::format!("renderD{}", 128 + n as u32), Inode::new(Kind::Char(CharDev::Drm(n, true)), S_IFCHR | 0o666, 5));
        }
    }
    if crate::bluetooth::present() {
        let _ = devd.add_child("hci0", Inode::new(Kind::Char(CharDev::Hci), S_IFCHR | 0o600, 5));
    }
    if crate::drivers::gpu::get().is_some() {
        let _ = devd.add_child("fb0", Inode::new(Kind::Char(CharDev::Fb), S_IFCHR | 0o666, 5));
    }
    if crate::drivers::snd::present() {
        let _ = devd.add_child("mixer", Inode::new(Kind::Char(CharDev::Mixer), S_IFCHR | 0o666, 5));
        let _ = devd.add_child("dsp", Inode::new(Kind::Char(CharDev::Dsp), S_IFCHR | 0o666, 5));
        let snd = Inode::new_dir(0o755);
        let _ = devd.add_child("snd", snd.clone());
        let _ = snd.add_child("controlC0", Inode::new(Kind::Char(CharDev::SndCtl), S_IFCHR | 0o666, 5));
    }
    if crate::drivers::gps::present() {
        let _ = devd.add_child("gps0", Inode::new(Kind::Char(CharDev::Gps), S_IFCHR | 0o600, 5));
    }
    let n_in = crate::drivers::input::devices().len();
    for a in crate::i2c::list() {
        let _ = devd.add_child(&alloc::format!("i2c-{}", a.id), Inode::new(Kind::Char(CharDev::I2c(a.id as u8)), S_IFCHR | 0o600, 5));
    }
    if n_in > 0 || crate::touch::present() {
        let d = Inode::new_dir(0o755);
        let _ = devd.add_child("input", d.clone());
        for i in 0..n_in {
            let _ = d.add_child(&alloc::format!("event{i}"), Inode::new(Kind::Char(CharDev::Input(i as u8)), S_IFCHR | 0o666, 5));
        }
        if crate::touch::present() {
            let _ = d.add_child(&alloc::format!("event{n_in}"), Inode::new(Kind::Char(CharDev::Touch), S_IFCHR | 0o600, 5));
        }
    }
    if crate::drivers::ir::present() {
        let _ = devd.add_child("lirc0", Inode::new(Kind::Char(CharDev::Lirc), S_IFCHR | 0o600, 5));
        let idir = match devd.child("input") {
            Ok(Some(d)) => d,
            _ => {
                let d = Inode::new_dir(0o755);
                let _ = devd.add_child("input", d.clone());
                d
            }
        };
        let _ = idir.add_child(&alloc::format!("event{n_in}"), Inode::new(Kind::Char(CharDev::IrKey), S_IFCHR | 0o600, 5));
    }
    for (n, (name, _)) in crate::drivers::disks().iter().enumerate() {
        let i = Inode::new(Kind::Char(CharDev::Blk(n as u8)), S_IFBLK | 0o660, 5);
        let _ = devd.add_child(name, i);
    }
}

pub fn pump() {
    super::tty::pump();
}

pub fn tick() {
    super::tty::tick();
}
