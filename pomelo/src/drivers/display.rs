// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Display: a linear 32-bit frame buffer.
//!
//! Driver for the Bochs/QEMU "dispi" display device (`-device bochs-display`
//! or `-device VGA`): mode setting through a handful of memory-mapped
//! registers, pixels in a PCI memory BAR.  Everything above this file only
//! sees a [`Framebuffer`], so other display devices (virtio-gpu, a UEFI GOP
//! frame buffer on real hardware) can provide the same thing later.  The UEFI
//! GOP frame buffer is such a source: [`init_boot_fb`] wraps the linear memory
//! the firmware set up, in whatever 32-bit pixel layout it uses.

use super::pci::{self, Bar};
use crate::mm::paging;
use crate::sync::RacyCell;

const VENDOR_QEMU: u16 = 0x1234;
const DEVICE_BOCHS_VGA: u16 = 0x1111;
const VENDOR_VBOX: u16 = 0x80ee;
const DEVICE_VBOX_VGA: u16 = 0xbeef;

// dispi registers: 16-bit, at offset 0x500 + 2 * index in the MMIO BAR.
const DISPI_BASE: u64 = 0x500;
const DISPI_ID: u64 = 0;
const DISPI_XRES: u64 = 1;
const DISPI_YRES: u64 = 2;
const DISPI_BPP: u64 = 3;
const DISPI_ENABLE: u64 = 4;
const DISPI_VIRT_WIDTH: u64 = 6;
const DISPI_VIRT_HEIGHT: u64 = 7;
const DISPI_X_OFFSET: u64 = 8;
const DISPI_Y_OFFSET: u64 = 9;
const ENABLED: u16 = 0x01;
const LFB_ENABLED: u16 = 0x40;

pub const WIDTH: u32 = 1024;
pub const HEIGHT: u32 = 768;
const BYTES_PER_PIXEL: u32 = 4;

/// Where each colour channel sits in a 32-bit pixel: (shift, width in bits).
#[derive(Clone, Copy, PartialEq)]
pub struct PixelFormat {
    pub red: (u8, u8),
    pub green: (u8, u8),
    pub blue: (u8, u8),
}

impl PixelFormat {
    /// Blue in the lowest byte: what the Bochs device and most GOP drivers use.
    pub const XRGB8888: PixelFormat = PixelFormat { red: (16, 8), green: (8, 8), blue: (0, 8) };
    pub const XBGR8888: PixelFormat = PixelFormat { red: (0, 8), green: (8, 8), blue: (16, 8) };

    /// From a UEFI bit mask (a contiguous run of bits); None if the mask is not usable.
    fn from_mask(mask: u32) -> Option<(u8, u8)> {
        if mask == 0 {
            return None;
        }
        let shift = mask.trailing_zeros();
        let run = mask >> shift;
        // Contiguous = the shifted mask is 2^n - 1.
        (run & run.wrapping_add(1) == 0).then_some((shift as u8, run.count_ones() as u8))
    }
}

/// A mapped linear 32-bit frame buffer.  Colours given to the console are
/// logical 0xRRGGBB; [`Framebuffer::pack`] converts them to the device layout.
#[derive(Clone, Copy)]
pub struct Framebuffer {
    pub format: PixelFormat,
    /// Kernel virtual address of the first pixel.
    pub virt: u64,
    /// Physical address (for mapping into user space).
    pub phys: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per scan line.
    pub stride: u32,
}

impl Framebuffer {
    pub fn size(&self) -> u64 {
        self.stride as u64 * self.height as u64
    }

    /// Convert a logical 0xRRGGBB colour to this frame buffer's pixel layout.
    pub fn pack(&self, rgb: u32) -> u32 {
        if self.format == PixelFormat::XRGB8888 {
            return rgb & 0x00ff_ffff;
        }
        let chan = |value: u32, (shift, bits): (u8, u8)| {
            // Keep the top `bits` bits of the 8-bit value.
            (if bits >= 8 { value << (bits - 8) } else { value >> (8 - bits) }) << shift
        };
        chan((rgb >> 16) & 0xff, self.format.red)
            | chan((rgb >> 8) & 0xff, self.format.green)
            | chan(rgb & 0xff, self.format.blue)
    }

    /// Bits that carry colour (everything but padding): flipping them inverts a pixel.
    pub fn colour_mask(&self) -> u32 {
        self.pack(0x00ff_ffff)
    }
}

/// Written once during boot, read-only afterwards.
static FRAMEBUFFER: RacyCell<Option<Framebuffer>> = RacyCell::new(None);

/// The whole device: what the DRM driver needs to program other modes.
#[derive(Clone, Copy)]
pub struct BochsInfo {
    /// Kernel virtual address of the dispi register page.
    mmio: u64,
    /// The video memory (kernel virtual address, size in bytes).
    pub vram: u64,
    pub vram_size: u64,
    pub pci: (u8, u8, u8),
    /// The mode the console runs in (restored when user space lets go; the preferred DRM mode).
    pub con_w: u32,
    pub con_h: u32,
}

static BOCHS: RacyCell<Option<BochsInfo>> = RacyCell::new(None);

pub fn bochs() -> Option<BochsInfo> {
    unsafe { *BOCHS.get() }
}

/// Largest video memory mapped (more is pointless for 32 bpp modes up to 4K).
const MAX_VRAM: u64 = 32 << 20;
/// `fbmap=uc` on the kernel command line maps the bochs frame buffer uncached again (A/B measurements, docs/BROWSER-SPEED.md).
pub static FB_UNCACHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

impl BochsInfo {
    fn reg(&self, index: u64) -> *mut u16 {
        (self.mmio + DISPI_BASE + index * 2) as *mut u16
    }

    /// Switch to a `w`x`h` 32 bpp mode (stride `w * 4`).  False if the device refuses.
    pub fn set_mode(&self, w: u32, h: u32) -> bool {
        if w == 0 || h == 0 || w > 0xffff || h > 0xffff || w as u64 * h as u64 * 4 > self.vram_size {
            return false;
        }
        // Safety: `mmio` maps the device's register page; the offsets are the documented dispi registers.
        unsafe {
            self.reg(DISPI_ENABLE).write_volatile(0);
            self.reg(DISPI_XRES).write_volatile(w as u16);
            self.reg(DISPI_YRES).write_volatile(h as u16);
            self.reg(DISPI_BPP).write_volatile(32);
            self.reg(DISPI_VIRT_WIDTH).write_volatile(w as u16);
            self.reg(DISPI_VIRT_HEIGHT).write_volatile(h as u16);
            self.reg(DISPI_X_OFFSET).write_volatile(0);
            self.reg(DISPI_Y_OFFSET).write_volatile(0);
            self.reg(DISPI_ENABLE).write_volatile(ENABLED | LFB_ENABLED);
            self.reg(DISPI_XRES).read_volatile() == w as u16 && self.reg(DISPI_YRES).read_volatile() == h as u16
        }
    }

    /// Back to the mode of the text console.
    pub fn restore_console_mode(&self) {
        self.set_mode(self.con_w, self.con_h);
    }
}

pub fn framebuffer() -> Option<Framebuffer> {
    unsafe { *FRAMEBUFFER.get() }
}

/// Find a display device, switch it to graphics mode and map its frame buffer.
pub fn init() -> Option<Framebuffer> {
    // QEMU's stdvga/bochs-display, or VirtualBox's VBoxVGA/VBoxSVGA (80ee:beef, which carries the same dispi registers in
    // its MMIO BAR 2).  Only used when the firmware gave no frame buffer; with a UEFI GOP frame buffer that one is used.
    let dev = pci::find_id(VENDOR_QEMU, DEVICE_BOCHS_VGA).or_else(|| pci::find_id(VENDOR_VBOX, DEVICE_VBOX_VGA))?;
    let Some(Bar::Memory { addr: fb_phys, size: fb_size, .. }) = dev.bar(0) else { return None };
    let Some(Bar::Memory { addr: mmio_phys, size: mmio_size, .. }) = dev.bar(2) else { return None };
    let needed = (WIDTH * HEIGHT * BYTES_PER_PIXEL) as u64;
    let mapped = fb_size.min(MAX_VRAM);
    if fb_size < needed || mmio_size < DISPI_BASE + 0x20 {
        println!("display: device memory too small ({} KiB)", fb_size / 1024);
        return None;
    }
    dev.enable(true, false, false);
    // Safety: both ranges are BARs of the display device, i.e. device memory.  The frame buffer is write-combining: with an
    // uncached mapping every DRM present (a full-screen copy of 3 MB under the big kernel lock) took about 10 ms, and a
    // browser window scrolled at 16 frames per second (docs/BROWSER-SPEED.md).
    let (mmio, virt) = unsafe {
        (
            paging::ioremap(mmio_phys, 0x1000)?,
            if FB_UNCACHED.load(core::sync::atomic::Ordering::Relaxed) { paging::ioremap(fb_phys, mapped)? } else { paging::ioremap_wc(fb_phys, mapped)? },
        )
    };
    let reg = |index: u64| (mmio + DISPI_BASE + index * 2) as *mut u16;
    // Safety: `mmio` maps the device's register page; the offsets are the documented dispi registers.
    unsafe {
        let id = reg(DISPI_ID).read_volatile();
        if id & 0xfff0 != 0xb0c0 {
            println!("display: unexpected dispi id {:#x}", id);
            return None;
        }
        reg(DISPI_ENABLE).write_volatile(0);
        reg(DISPI_XRES).write_volatile(WIDTH as u16);
        reg(DISPI_YRES).write_volatile(HEIGHT as u16);
        reg(DISPI_BPP).write_volatile((BYTES_PER_PIXEL * 8) as u16);
        reg(DISPI_VIRT_WIDTH).write_volatile(WIDTH as u16);
        reg(DISPI_VIRT_HEIGHT).write_volatile(HEIGHT as u16);
        reg(DISPI_X_OFFSET).write_volatile(0);
        reg(DISPI_Y_OFFSET).write_volatile(0);
        reg(DISPI_ENABLE).write_volatile(ENABLED | LFB_ENABLED);
        if reg(DISPI_XRES).read_volatile() != WIDTH as u16 || reg(DISPI_YRES).read_volatile() != HEIGHT as u16 {
            println!("display: the device refused {}x{}", WIDTH, HEIGHT);
            return None;
        }
    }
    unsafe { *BOCHS.get() = Some(BochsInfo { mmio, vram: virt, vram_size: mapped, pci: (dev.bus, dev.dev, dev.func), con_w: WIDTH, con_h: HEIGHT }) };
    let fb = Framebuffer { format: PixelFormat::XRGB8888, virt, phys: fb_phys, width: WIDTH, height: HEIGHT, stride: WIDTH * BYTES_PER_PIXEL };
    unsafe { *FRAMEBUFFER.get() = Some(fb) };
    println!(
        "display: bochs-display {:02x}:{:02x}.{} {}x{} 32bpp, frame buffer at {:#x}",
        dev.bus, dev.dev, dev.func, WIDTH, HEIGHT, fb_phys
    );
    Some(fb)
}

/// QEMU stdvga (1234:1111) whose own video memory is the firmware (GOP/VBE) frame buffer `fb`: take over its dispi registers so that the
/// DRM driver can switch modes at run time (the firmware frame buffer itself cannot).  The current mode and the frame buffer stay as the
/// firmware left them until user space sets another one; leaving DRM programs the same mode again.  False (nothing changed) for any other
/// device or layout: bochs-display with a GOP of another size, a stride that is not width*4, a non-BGRX layout, no dispi registers.
pub fn adopt_bochs(fb: &Framebuffer) -> bool {
    if bochs().is_some() || fb.format != PixelFormat::XRGB8888 || fb.stride != fb.width * BYTES_PER_PIXEL {
        return false;
    }
    let Some(dev) = pci::find_id(VENDOR_QEMU, DEVICE_BOCHS_VGA) else { return false };
    let Some(Bar::Memory { addr: fb_phys, size: fb_size, .. }) = dev.bar(0) else { return false };
    let Some(Bar::Memory { addr: mmio_phys, size: mmio_size, .. }) = dev.bar(2) else { return false };
    if fb.phys < fb_phys || fb.phys >= fb_phys + fb_size || mmio_size < DISPI_BASE + 0x20 || fb_size < (fb.width * fb.height * BYTES_PER_PIXEL) as u64 {
        return false;
    }
    dev.enable(true, false, false);
    let mapped = fb_size.min(MAX_VRAM);
    // Safety: both ranges are BARs of the display device, i.e. device memory (as in `init`).
    let Some((mmio, vram)) = (unsafe { paging::ioremap(mmio_phys, 0x1000).zip(paging::ioremap_wc(fb_phys, mapped)) }) else { return false };
    let reg = |index: u64| (mmio + DISPI_BASE + index * 2) as *mut u16;
    // Safety: `mmio` maps the device's register page; the offsets are the documented dispi registers.  Only reads: the mode is the firmware's.
    let ok = unsafe {
        reg(DISPI_ID).read_volatile() & 0xfff0 == 0xb0c0
            && reg(DISPI_ENABLE).read_volatile() & ENABLED != 0
            && reg(DISPI_XRES).read_volatile() as u32 == fb.width
            && reg(DISPI_YRES).read_volatile() as u32 == fb.height
            && reg(DISPI_BPP).read_volatile() == 32
    };
    if !ok || fb.phys != fb_phys {
        println!("display: stdvga dispi registers do not describe the firmware frame buffer ({}x{}): no mode switching", fb.width, fb.height);
        return false;
    }
    unsafe { *BOCHS.get() = Some(BochsInfo { mmio, vram, vram_size: mapped, pci: (dev.bus, dev.dev, dev.func), con_w: fb.width, con_h: fb.height }) };
    println!("display: bochs dispi registers of {:02x}:{:02x}.{} adopted for the firmware frame buffer {}x{} ({} MiB video memory): run-time mode switching", dev.bus, dev.dev, dev.func, fb.width, fb.height, mapped >> 20);
    true
}

/// Use the frame buffer the firmware set up (UEFI GOP) instead of programming a display device.
pub fn init_boot_fb(info: &crate::arch::handoff::FbInfo) -> Option<Framebuffer> {
    use crate::arch::handoff::{FB_BGRX, FB_MASK, FB_RGBX};
    let format = match info.format {
        FB_BGRX => PixelFormat::XRGB8888,
        FB_RGBX => PixelFormat::XBGR8888,
        FB_MASK => {
            let (r, g, b) = (info.red_mask, info.green_mask, info.blue_mask);
            let parsed = PixelFormat::from_mask(r).zip(PixelFormat::from_mask(g)).zip(PixelFormat::from_mask(b));
            // Channels must fit in the pixel and not overlap.
            match parsed {
                Some(((red, green), blue)) if r & g == 0 && r & b == 0 && g & b == 0 => PixelFormat { red, green, blue },
                _ => {
                    // Some firmware reports "bit mask" with masks that mean nothing (zero, overlapping): a 32-bit
                    // BGRX frame buffer is what every such machine has.  Better a console with maybe odd colours
                    // than none.
                    println!("display: GOP bit masks {r:#x}/{g:#x}/{b:#x} unusable, assuming BGRX");
                    PixelFormat::XRGB8888
                }
            }
        }
        _ => return None,
    };
    // Safety: the firmware described this range as the display's linear frame buffer.
    // A firmware that reports a frame buffer smaller than stride * height would let the console run off the mapping.
    let need = info.stride_px as u64 * info.height as u64 * BYTES_PER_PIXEL as u64;
    let size = if info.size < need { println!("display: GOP frame buffer size {} is below stride*height {}: extended", info.size, need); need } else { info.size };
    if info.width < 16 || info.height < 16 || info.stride_px < info.width || info.stride_px > 16384 || info.height > 16384 {
        println!("display: implausible GOP geometry {}x{} stride {}", info.width, info.height, info.stride_px);
        return None;
    }
    let virt = unsafe { paging::ioremap_wc(info.base, size)? };
    let fb = Framebuffer {
        format,
        virt,
        phys: info.base,
        width: info.width,
        height: info.height,
        stride: info.stride_px * BYTES_PER_PIXEL,
    };
    unsafe { *FRAMEBUFFER.get() = Some(fb) };
    Some(fb)
}
