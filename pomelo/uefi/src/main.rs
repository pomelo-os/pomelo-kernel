// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Pomelo UEFI loader (`\EFI\BOOT\BOOTX64.EFI`).
//!
//! What a PC's firmware cannot do for us, this program does:
//!
//! 1. collect what only boot services can tell: the GOP frame buffer, the ACPI
//!    and SMBIOS tables, Secure Boot state, the partition we were started from;
//! 2. read the kernel command line (`\EFI\pomelo\cmdline.txt`, else the load options);
//! 3. load `\EFI\pomelo\kernel.elf` (the very ELF the PVH path boots) into
//!    whatever physical memory the firmware has free;
//! 4. fetch the memory map and call `ExitBootServices`, retrying when the map
//!    key went stale;
//! 5. build page tables (identity + direct map + kernel image), then jump into
//!    the kernel's 64-bit entry with a pointer to the hand-off block.
//!
//! Everything the kernel needs afterwards lives in ONE allocation of type
//! `EfiLoaderData` like the kernel image (an OS-defined type 0x8000504d crashed VirtualBox's older
//! EDK2 inside ExitBootServices); the kernel keeps the range because the hand-off block names it.

#![no_std]
#![no_main]

mod rsa;
mod sha256;
mod sys;

#[path = "../../src/arch/handoff.rs"]
#[allow(dead_code)]
mod handoff;

use core::fmt::Write;
use core::ptr::{null, null_mut};
use sys::*;

const PAGE: u64 = 4096;
const GIB: u64 = 1 << 30;
/// The loader's own direct map stops here: it only has to cover what the kernel reads before it builds its own (the
/// hand-off, the memory map, the first GiB for its early frame allocator).  The kernel maps all RAM itself (up to 64 TiB);
/// capping this keeps the loader's page tables (one 4 KiB directory per GiB, below 4 GiB) small on a machine with TiBs.
const MAX_DIRECT: u64 = 64 * GIB;
/// Link-time virtual base of the kernel half (see linker.ld).
const KERNEL_VMA: u64 = 0xffff_ffff_8000_0000;
const MAX_SMBIOS: usize = 256 * 1024;
/// Descriptors of headroom for the memory map: allocating its own buffer splits entries.
const MAP_SLACK_BASE: usize = 64;

static mut SYSTEM_TABLE: *mut SystemTable = null_mut();

// ---------------------------------------------------------------------------
// Console output (also reaches the serial port on OVMF, which tests read).
// ---------------------------------------------------------------------------

struct Out;

/// Everything the loader printed, for `\POMELO.LOG` on the ESP (see `write_boot_logs`).
const LOG_REGION: usize = 32 * 1024;
static mut LOGBUF: [u8; LOG_REGION] = [0; LOG_REGION];
static mut LOGLEN: usize = 0;

fn log_push(s: &str) {
    // Safety: the loader is single threaded.
    unsafe {
        let len = LOGLEN;
        let n = s.len().min(LOG_REGION - 1 - len);
        core::slice::from_raw_parts_mut((core::ptr::addr_of_mut!(LOGBUF) as *mut u8).add(len), n).copy_from_slice(&s.as_bytes()[..n]);
        LOGLEN = len + n;
    }
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        log_push(s);
        if splash::quiet() {
            // the boot splash owns the screen: text goes to the serial port only
            splash::log_serial(s);
            return Ok(());
        }
        let mut buf = [0u16; 130];
        let mut n = 0;
        // Flush before the buffer could overflow; each byte can produce two units (CR LF).
        let flush = |buf: &mut [u16; 130], n: &mut usize| {
            buf[*n] = 0;
            // Mirror to COM1 (VirtualBox "raw file" serial port): the loader's lines end up in the log the user sends back.
            // Only when the firmware's own ConOut does not already drive the UART: OVMF's does, and two
            // writers on COM1 double and interleave every line ("SecureBoot=pomelo-efi: SecureBoot=00").
            if !console_on_serial() {
                for &u in &buf[..*n] {
                    if u < 0x80 && u != 0 {
                        serial_puts(&[u as u8]);
                    }
                }
            }
            // Safety: `SYSTEM_TABLE` is set at entry; ConOut may be null on headless machines.
            unsafe {
                let st = SYSTEM_TABLE;
                if !st.is_null() && !(*st).con_out.is_null() {
                    let out = (*st).con_out;
                    ((*out).output_string)(out, buf.as_ptr());
                }
            }
            *n = 0;
        };
        for b in s.bytes() {
            if b == b'\n' {
                buf[n] = b'\r' as u16;
                n += 1;
            }
            buf[n] = b as u16;
            n += 1;
            if n >= 126 {
                flush(&mut buf, &mut n);
            }
        }
        if n > 0 {
            flush(&mut buf, &mut n);
        }
        Ok(())
    }
}

macro_rules! say {
    ($($arg:tt)*) => {{ let _ = writeln!(Out, $($arg)*); }};
}

mod secure;
mod splash;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    say!("pomelo-efi: PANIC: {}", info);
    loop {
        // Safety: halting is always fine; nothing is left to run.
        unsafe { core::arch::asm!("hlt") }
    }
}

fn bs() -> &'static BootServices {
    // Safety: set at entry, boot services stay valid until ExitBootServices.
    unsafe { &*(*SYSTEM_TABLE).boot_services }
}

// ---------------------------------------------------------------------------
// Small helpers.
// ---------------------------------------------------------------------------

fn rd32(p: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(p.get(off..off + 4)?.try_into().ok()?))
}

fn rd64(p: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(p.get(off..off + 8)?.try_into().ok()?))
}

/// An ASCII string as a NUL-terminated UCS-2 array (file names, variable names).
fn ucs2<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (i, b) in s.bytes().enumerate() {
        out[i] = b as u16;
    }
    out
}

fn check(what: &str, status: Status) -> Result<(), Status> {
    if is_error(status) {
        say!("pomelo-efi: {} failed: status {:#x}", what, status);
        Err(status)
    } else {
        Ok(())
    }
}

const ESP_DIR: &str = "\\EFI\\pomelo\\";

// ---------------------------------------------------------------------------
// Files on the boot volume.
// ---------------------------------------------------------------------------

struct Volume {
    root: *mut File,
}

impl Volume {
    fn open(image: Handle) -> Result<(Volume, *const LoadedImage), Status> {
        let mut li: *mut core::ffi::c_void = null_mut();
        // Safety: standard boot-services calls with valid out pointers.
        unsafe {
            check("LoadedImage", (bs().handle_protocol)(image, &LOADED_IMAGE_PROTOCOL, &mut li))?;
            let li = li as *const LoadedImage;
            let mut fs: *mut core::ffi::c_void = null_mut();
            check("SimpleFileSystem", (bs().handle_protocol)((*li).device_handle, &SIMPLE_FILE_SYSTEM_PROTOCOL, &mut fs))?;
            let fs = fs as *mut SimpleFileSystem;
            let mut root = null_mut();
            check("OpenVolume", ((*fs).open_volume)(fs, &mut root))?;
            Ok((Volume { root }, li))
        }
    }

    fn file(&self, path: &str) -> Result<FileHandle, Status> {
        let name = ucs2::<96>(path);
        let mut f = null_mut();
        // Safety: `root` is an open directory; `name` is NUL terminated.
        let st = unsafe { ((*self.root).open)(self.root, &mut f, name.as_ptr(), FILE_MODE_READ, 0) };
        if is_error(st) {
            return Err(st);
        }
        Ok(FileHandle(f))
    }
}

struct FileHandle(*mut File);

impl FileHandle {
    fn size(&self) -> Result<u64, Status> {
        let mut buf = [0u64; 64]; // EFI_FILE_INFO with a short name; 8-byte aligned
        let mut len = core::mem::size_of_val(&buf);
        // Safety: buffer and length describe valid memory.
        let st = unsafe { ((*self.0).get_info)(self.0, &FILE_INFO, &mut len, buf.as_mut_ptr() as *mut u8) };
        if is_error(st) {
            return Err(st);
        }
        Ok(buf[1]) // FileSize follows the Size field
    }

    fn seek(&self, pos: u64) -> Result<(), Status> {
        // Safety: valid open file.
        let st = unsafe { ((*self.0).set_position)(self.0, pos) };
        if is_error(st) { Err(st) } else { Ok(()) }
    }

    /// Fill `buf` completely or fail.
    fn read_exact(&self, buf: &mut [u8]) -> Result<(), Status> {
        let mut done = 0;
        while done < buf.len() {
            // Large requests are split: some firmware file systems misbehave on huge reads.
            let mut n = (buf.len() - done).min(2 << 20);
            // Safety: `buf[done..]` has at least `n` bytes.
            let st = unsafe { ((*self.0).read)(self.0, &mut n, buf.as_mut_ptr().add(done)) };
            if is_error(st) {
                return Err(st);
            }
            if n == 0 {
                return Err(NOT_FOUND); // short file
            }
            done += n;
            splash::advance(n);
        }
        Ok(())
    }
}

impl FileHandle {
    fn write_all(&self, buf: &[u8]) -> Result<(), Status> {
        let mut done = 0;
        while done < buf.len() {
            let mut n = (buf.len() - done).min(64 * 1024);
            // Safety: `buf[done..]` has at least `n` bytes.
            let st = unsafe { ((*self.0).write)(self.0, &mut n, buf.as_ptr().add(done)) };
            if is_error(st) {
                return Err(st);
            }
            if n == 0 {
                return Err(NOT_FOUND);
            }
            done += n;
        }
        Ok(())
    }

    fn flush(&self) {
        // Safety: valid open file.
        unsafe { ((*self.0).flush)(self.0) };
    }

    /// Delete the file (this also closes the handle).
    fn delete(self) {
        // Safety: valid open file; after Delete the handle is gone, so `Drop` must not close it again.
        unsafe { ((*self.0).delete)(self.0) };
        core::mem::forget(self);
    }
}

impl Volume {
    /// Open (and with `create`, create) `path` below the root for reading and writing.
    fn file_rw(&self, path: &str, create: bool) -> Result<FileHandle, Status> {
        let name = ucs2::<96>(path);
        let mut f = null_mut();
        // Safety: `root` is an open directory; `name` is NUL terminated.
        let st = unsafe { ((*self.root).open)(self.root, &mut f, name.as_ptr(), if create { FILE_MODE_CREATE_RW } else { FILE_MODE_RW }, 0) };
        if is_error(st) {
            return Err(st);
        }
        Ok(FileHandle(f))
    }
}

/// Size and layout of `\POMELO.LOG`: 32 KiB loader region, kernel log up to 448 KiB, "last words" up to 512 KiB
/// (src/bootlog.rs reads the same constants).
const LOGFILE_SIZE: usize = 512 * 1024;
static mut OLDLOG: [u8; LOGFILE_SIZE] = [0; LOGFILE_SIZE];
static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];

fn trim_zeros(b: &[u8]) -> &[u8] {
    let mut n = b.len();
    while n > 0 && b[n - 1] == 0 {
        n -= 1;
    }
    &b[..n]
}

/// Write the loader log to the ESP.  `first`: also move the previous boot's `\POMELO.LOG` to `\PREV.LOG` and zero the
/// file (the kernel overwrites its own 416 KiB in place and never changes the FAT).  Failures are ignored: a read-only
/// stick, an optical drive or a firmware without write support just means there is no file.
fn write_boot_logs(image: Handle, first: bool) {
    let Ok((vol, _)) = Volume::open(image) else { return };
    let Ok(f) = vol.file_rw("POMELO.LOG", true) else { return };
    if first {
        let size = f.size().unwrap_or(0) as usize;
        if size > 0 && size <= LOGFILE_SIZE && f.seek(0).is_ok() {
            // Safety: single threaded; the buffer is only used here.
            let old = unsafe { core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(OLDLOG) as *mut u8, size) };
            if f.read_exact(old).is_ok() {
                let parts = [trim_zeros(&old[..size.min(LOG_REGION)]), trim_zeros(&old[size.min(LOG_REGION)..size.min(448 * 1024)]), trim_zeros(&old[size.min(448 * 1024)..])];
                if parts.iter().any(|p| !p.is_empty()) {
                    if let Ok(p) = vol.file_rw("PREV.LOG", false) {
                        p.delete();
                    }
                    if let Ok(p) = vol.file_rw("PREV.LOG", true) {
                        let _ = p.write_all(b"=== previous boot: loader log ===\n");
                        let _ = p.write_all(parts[0]);
                        let _ = p.write_all(b"\n=== previous boot: kernel log ===\n");
                        let _ = p.write_all(parts[1]);
                        let _ = p.write_all(b"\n=== previous boot: last words (panic / shutdown) ===\n");
                        let _ = p.write_all(parts[2]);
                        p.flush();
                    }
                }
            }
        }
        if f.seek(0).is_ok() {
            for _ in 0..LOGFILE_SIZE / ZEROS.len() {
                if f.write_all(&ZEROS).is_err() {
                    break;
                }
            }
            f.flush();
        }
    }
    if f.seek(0).is_ok() {
        // Safety: single threaded.
        let text = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(LOGBUF) as *const u8, LOGLEN) };
        let _ = f.write_all(text);
        f.flush();
    }
}

impl Drop for FileHandle {
    fn drop(&mut self) {
        // Safety: we own the handle.
        unsafe { ((*self.0).close)(self.0) };
    }
}

// ---------------------------------------------------------------------------
// The kernel image.
// ---------------------------------------------------------------------------

struct Segment {
    vaddr: u64,
    paddr: u64,
    memsz: u64,
}

struct Kernel {
    /// Physical address of the first loaded byte (the byte linked at `min_paddr`).
    base: u64,
    size: u64,
    min_paddr: u64,
    entry: u64,
    segs: [Segment; 8],
    nsegs: usize,
}

fn alloc_pages(kind: u32, mem_type: u32, pages: usize, max: u64) -> Result<u64, Status> {
    let mut addr = max;
    // Safety: valid out pointer.
    let st = unsafe { (bs().allocate_pages)(kind, mem_type, pages, &mut addr) };
    if is_error(st) { Err(st) } else { Ok(addr) }
}

/// Where the kernel ELF is read from: the file, or a buffer that was already verified.
enum Src<'a> {
    File(FileHandle),
    Mem(&'a [u8]),
}

impl Src<'_> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), Status> {
        match self {
            Src::File(f) => {
                f.seek(off)?;
                f.read_exact(buf)
            }
            Src::Mem(m) => {
                let o = usize::try_from(off).map_err(|_| INVALID_PARAMETER)?;
                let end = o.checked_add(buf.len()).ok_or(INVALID_PARAMETER)?;
                buf.copy_from_slice(m.get(o..end).ok_or(INVALID_PARAMETER)?);
                Ok(())
            }
        }
    }
}

fn load_kernel(vol: &Volume, mem: Option<&[u8]>) -> Result<Kernel, Status> {
    let path = alloc_path("kernel.elf");
    let f = match mem {
        Some(m) => Src::Mem(m),
        None => Src::File(vol.file(path.as_str()).map_err(|s| {
            say!("pomelo-efi: cannot open {}: status {:#x}", path.as_str(), s);
            s
        })?),
    };
    let mut eh = [0u8; 64];
    f.read_at(0, &mut eh).map_err(|_| NOT_FOUND)?;
    let bad = |why: &str| {
        say!("pomelo-efi: kernel.elf: {}", why);
        INVALID_PARAMETER
    };
    if &eh[..4] != b"\x7fELF" || eh[4] != 2 || eh[5] != 1 {
        return Err(bad("not a little-endian ELF64 file"));
    }
    let (e_type, e_machine) = (u16::from_le_bytes([eh[16], eh[17]]), u16::from_le_bytes([eh[18], eh[19]]));
    if e_type != 2 || e_machine != 62 {
        return Err(bad("not an x86-64 executable"));
    }
    let phoff = rd64(&eh, 32).unwrap_or(0);
    let phentsize = u16::from_le_bytes([eh[54], eh[55]]) as usize;
    let phnum = u16::from_le_bytes([eh[56], eh[57]]) as usize;
    if phentsize != 56 || phnum == 0 || phnum > 16 {
        return Err(bad("unsupported program header table"));
    }
    let mut ph = [0u8; 56 * 16];
    f.read_at(phoff, &mut ph[..56 * phnum]).map_err(|_| bad("cannot read program headers"))?;

    let mut k = Kernel {
        base: 0,
        size: 0,
        min_paddr: u64::MAX,
        entry: 0,
        segs: core::array::from_fn(|_| Segment { vaddr: 0, paddr: 0, memsz: 0 }),
        nsegs: 0,
    };
    let mut max_end = 0u64;
    for i in 0..phnum {
        let p = &ph[i * 56..(i + 1) * 56];
        let (kind, offset, vaddr, paddr) = (rd32(p, 0).unwrap(), rd64(p, 8).unwrap(), rd64(p, 16).unwrap(), rd64(p, 24).unwrap());
        let (filesz, memsz) = (rd64(p, 32).unwrap(), rd64(p, 40).unwrap());
        match kind {
            1 if memsz > 0 => {
                if filesz > memsz || k.nsegs == k.segs.len() || vaddr % PAGE != paddr % PAGE {
                    return Err(bad("malformed PT_LOAD"));
                }
                k.min_paddr = k.min_paddr.min(paddr);
                max_end = max_end.max(paddr.checked_add(memsz).ok_or_else(|| bad("segment overflow"))?);
                k.segs[k.nsegs] = Segment { vaddr, paddr, memsz };
                k.nsegs += 1;
            }
            4 if filesz >= 24 && filesz <= 512 => {
                // Look for the "Pomelo" note (type 1): the virtual address of the 64-bit entry.
                let mut note = [0u8; 512];
                if f.read_at(offset, &mut note[..filesz as usize]).is_ok() {
                    let mut pos = 0usize;
                    while pos + 12 <= filesz as usize {
                        let (nsz, dsz, ty) =
                            (rd32(&note, pos).unwrap() as usize, rd32(&note, pos + 4).unwrap() as usize, rd32(&note, pos + 8).unwrap());
                        let name = pos + 12;
                        let desc = name + ((nsz + 3) & !3);
                        if desc + dsz > filesz as usize {
                            break;
                        }
                        if ty == 1 && nsz == 7 && &note[name..name + 7] == b"Pomelo\0" && dsz == 8 {
                            k.entry = rd64(&note, desc).unwrap();
                        }
                        pos = desc + ((dsz + 3) & !3);
                    }
                }
            }
            _ => {}
        }
    }
    if k.nsegs == 0 || k.entry < KERNEL_VMA {
        return Err(bad("no PT_LOAD segments or no Pomelo UEFI entry note (built without UEFI support?)"));
    }
    k.size = (max_end - k.min_paddr + PAGE - 1) & !(PAGE - 1);
    if k.size > GIB {
        return Err(bad("image larger than 1 GiB"));
    }
    k.base = alloc_pages(ALLOCATE_ANY_PAGES, LOADER_DATA, (k.size / PAGE) as usize, 0).map_err(|s| {
        say!("pomelo-efi: no memory for the kernel ({} KiB): status {:#x}", k.size / 1024, s);
        s
    })?;
    // Safety: freshly allocated, identity mapped by the firmware.
    unsafe { core::ptr::write_bytes(k.base as *mut u8, 0, k.size as usize) };
    for i in 0..phnum {
        let p = &ph[i * 56..(i + 1) * 56];
        if rd32(p, 0).unwrap() != 1 || rd64(p, 40).unwrap() == 0 {
            continue;
        }
        let (offset, paddr, filesz) = (rd64(p, 8).unwrap(), rd64(p, 24).unwrap(), rd64(p, 32).unwrap());
        // Safety: [paddr - min, paddr - min + filesz) lies inside the allocation (filesz <= memsz).
        let dst = unsafe { core::slice::from_raw_parts_mut((k.base + (paddr - k.min_paddr)) as *mut u8, filesz as usize) };
        f.read_at(offset, dst).map_err(|s| {
            say!("pomelo-efi: reading kernel.elf failed: {:#x}", s);
            s
        })?;
    }
    Ok(k)
}

/// `\EFI\pomelo\<name>` in a small fixed buffer.
struct PathBuf {
    buf: [u8; 64],
    len: usize,
}

impl PathBuf {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

fn alloc_path(name: &str) -> PathBuf {
    let mut p = PathBuf { buf: [0; 64], len: 0 };
    for part in [ESP_DIR, name] {
        p.buf[p.len..p.len + part.len()].copy_from_slice(part.as_bytes());
        p.len += part.len();
    }
    p
}

// ---------------------------------------------------------------------------
// Firmware facts.
// ---------------------------------------------------------------------------

/// Command line: `cmdline.txt` next to the kernel, else the image's load options.
fn read_cmdline(vol: &Volume, li: *const LoadedImage, h: &mut handoff::Handoff) {
    let mut raw = [0u8; 1024];
    let mut len = 0usize;
    let path = alloc_path("cmdline.txt");
    if let Ok(f) = vol.file(path.as_str()) {
        if let Ok(size) = f.size() {
            let n = (size as usize).min(raw.len());
            if n > 0 && f.read_exact(&mut raw[..n]).is_ok() {
                len = n;
                h.cmdline_source = handoff::CMDLINE_FILE;
            }
        }
    }
    read_cmdline_rest(li, h, raw, len, false)
}

/// Load options (unless `secure`), then convert the raw text into `h.cmdline`.
fn read_cmdline_rest(li: *const LoadedImage, h: &mut handoff::Handoff, mut raw: [u8; 1024], mut len: usize, secure: bool) {
    if len == 0 && !secure {
        // Safety: the loaded-image protocol is valid while boot services run.
        let (ptr, size) = unsafe { ((*li).load_options, (*li).load_options_size as usize) };
        if !ptr.is_null() && size > 0 {
            let n = size.min(raw.len());
            // Safety: the firmware promises `size` readable bytes.
            raw[..n].copy_from_slice(unsafe { core::slice::from_raw_parts(ptr, n) });
            len = n;
            h.cmdline_source = handoff::CMDLINE_LOAD_OPTIONS;
        }
    }
    // Text may be UTF-16 (a BOM, or load options typed in a boot manager) or plain ASCII/UTF-8.
    let utf16 = len >= 2 && (raw[0] == 0xff && raw[1] == 0xfe || (len % 2 == 0 && raw[1] == 0 && raw[0] != 0));
    let mut out = 0usize;
    let mut push = |c: u32| {
        // Newlines and tabs become blanks; other control characters are dropped.
        let b = match c {
            0x0a | 0x0d | 0x09 => b' ',
            0x20..=0x7e => c as u8,
            _ => return,
        };
        if out < handoff::CMDLINE_MAX - 1 && !(b == b' ' && (out == 0 || h.cmdline[out - 1] == b' ')) {
            h.cmdline[out] = b;
            out += 1;
        }
    };
    if utf16 {
        for pair in raw[..len & !1].chunks_exact(2) {
            let c = u16::from_le_bytes([pair[0], pair[1]]) as u32;
            if c == 0xfeff {
                continue;
            }
            if c == 0 {
                break;
            }
            push(c);
        }
    } else {
        for &b in &raw[..len] {
            if b == 0 {
                break;
            }
            push(b as u32);
        }
    }
    while out > 0 && h.cmdline[out - 1] == b' ' {
        out -= 1;
    }
    h.cmdline_len = out as u32;
    if out == 0 {
        h.cmdline_source = handoff::CMDLINE_NONE;
    }
}

/// The frame buffer of the GOP instance on the console handle, else of the first usable one.
fn find_framebuffer() -> handoff::FbInfo {
    let mut fb = handoff::FbInfo {
        base: 0,
        size: 0,
        width: 0,
        height: 0,
        stride_px: 0,
        format: handoff::FB_NONE,
        red_mask: 0,
        green_mask: 0,
        blue_mask: 0,
        reserved_mask: 0,
    };
    let mut count = 0usize;
    let mut handles: *mut Handle = null_mut();
    // Safety: standard calls; `handles` is pool memory freed below.
    unsafe {
        let st = (bs().locate_handle_buffer)(BY_PROTOCOL, &GRAPHICS_OUTPUT_PROTOCOL, null_mut(), &mut count, &mut handles);
        if is_error(st) || handles.is_null() {
            return fb;
        }
        let console = (*SYSTEM_TABLE).console_out_handle;
        let mut best: Option<*const GraphicsOutput> = None;
        for i in 0..count {
            let h = *handles.add(i);
            let mut gop: *mut core::ffi::c_void = null_mut();
            if is_error((bs().handle_protocol)(h, &GRAPHICS_OUTPUT_PROTOCOL, &mut gop)) || gop.is_null() {
                continue;
            }
            let gop = gop as *const GraphicsOutput;
            let (mode, info) = ((*gop).mode, if (*gop).mode.is_null() { null() } else { (*(*gop).mode).info });
            // BltOnly modes have no linear frame buffer we could write to.
            if mode.is_null() || info.is_null() || (*info).pixel_format >= GOP_BLT_ONLY || (*mode).frame_buffer_base == 0 {
                continue;
            }
            if h == console {
                best = Some(gop);
                break;
            }
            best.get_or_insert(gop);
        }
        if let Some(gop) = best {
            let (mode, info) = ((*gop).mode, (*(*gop).mode).info);
            fb = handoff::FbInfo {
                base: (*mode).frame_buffer_base,
                size: (*mode).frame_buffer_size as u64,
                width: (*info).width,
                height: (*info).height,
                stride_px: (*info).pixels_per_scan_line,
                format: match (*info).pixel_format {
                    GOP_RGBX => handoff::FB_RGBX,
                    GOP_BGRX => handoff::FB_BGRX,
                    _ => handoff::FB_MASK,
                },
                red_mask: (*info).red_mask,
                green_mask: (*info).green_mask,
                blue_mask: (*info).blue_mask,
                reserved_mask: (*info).reserved_mask,
            };
        }
        (bs().free_pool)(handles as *mut u8);
    }
    fb
}

fn read_u8_variable(name: &str) -> i32 {
    let n = ucs2::<16>(name);
    let mut size = 1usize;
    let mut data = [0u8; 1];
    // Safety: runtime services are valid until ExitBootServices; buffers are valid.
    let st = unsafe {
        let rt = (*SYSTEM_TABLE).runtime_services;
        if rt.is_null() {
            return -1;
        }
        ((*rt).get_variable)(n.as_ptr(), &GLOBAL_VARIABLE, null_mut(), &mut size, data.as_mut_ptr())
    };
    match st {
        SUCCESS if size == 1 => data[0] as i32,
        // Firmware without Secure Boot support has neither variable; like Linux, treat
        // that as "off" rather than "unknown".
        NOT_FOUND => 0,
        other => {
            say!("pomelo-efi: GetVariable({}) status {:#x}", name, other);
            -1
        }
    }
}

/// Walk the loader's device path for the hard-drive (partition) node.
fn find_boot_disk(li: *const LoadedImage) -> handoff::BootDisk {
    let mut d = handoff::BootDisk { valid: 0, partition_number: 0, start_lba: 0, size_lba: 0, signature_type: 0, _pad: 0, signature: [0; 16] };
    let mut dp: *mut core::ffi::c_void = null_mut();
    // Safety: node headers are read within the 4-byte header and the declared length, at most 64 nodes deep.
    unsafe {
        if is_error((bs().handle_protocol)((*li).device_handle, &DEVICE_PATH_PROTOCOL, &mut dp)) || dp.is_null() {
            return d;
        }
        let mut node = dp as *const u8;
        for _ in 0..64 {
            let (ty, sub) = (*node, *node.add(1));
            let len = u16::from_le_bytes([*node.add(2), *node.add(3)]) as usize;
            if ty == 0x7f || len < 4 {
                break;
            }
            if ty == 4 && sub == 1 && len >= 42 {
                let b = core::slice::from_raw_parts(node, len);
                d.partition_number = rd32(b, 4).unwrap_or(0);
                d.start_lba = rd64(b, 8).unwrap_or(0);
                d.size_lba = rd64(b, 16).unwrap_or(0);
                d.signature.copy_from_slice(&b[24..40]);
                d.signature_type = b[41] as u32;
                d.valid = 1;
            }
            node = node.add(len);
        }
    }
    d
}

struct Tables {
    rsdp: u64,
    rsdp_revision: u32,
    smbios_ep: u64,
    smbios3: bool,
    esrt: u64,
}

fn find_tables() -> Tables {
    let mut t = Tables { rsdp: 0, rsdp_revision: 0, smbios_ep: 0, smbios3: false, esrt: 0 };
    // Safety: the configuration table array is `number_of_table_entries` long.
    let entries = unsafe {
        let st = &*SYSTEM_TABLE;
        core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries)
    };
    let valid_rsdp = |p: u64, need_v2: bool| -> bool {
        if p == 0 {
            return false;
        }
        // Safety: firmware table; the first 20 (ACPI 1.0) or 36 (2.0) bytes are what the checksum covers.
        let b = unsafe { core::slice::from_raw_parts(p as *const u8, 36) };
        if &b[..8] != b"RSD PTR " {
            return false;
        }
        let sum = |n: usize| b[..n].iter().fold(0u8, |a, x| a.wrapping_add(*x));
        sum(20) == 0 && (!need_v2 || (b[15] >= 2 && sum(36) == 0))
    };
    // ACPI 2.0 pointer first, as Linux does; fall back to the 1.0 one.
    for e in entries {
        if e.guid == ACPI_20_TABLE && valid_rsdp(e.table as u64, true) {
            t.rsdp = e.table as u64;
            t.rsdp_revision = 2;
        }
    }
    if t.rsdp == 0 {
        for e in entries {
            if e.guid == ACPI_10_TABLE && valid_rsdp(e.table as u64, false) {
                t.rsdp = e.table as u64;
                t.rsdp_revision = 1;
            }
        }
    }
    for e in entries {
        if e.guid == SMBIOS3_TABLE {
            t.smbios_ep = e.table as u64;
            t.smbios3 = true;
        } else if e.guid == SMBIOS_TABLE && !t.smbios3 {
            t.smbios_ep = e.table as u64;
        } else if e.guid == ESRT_TABLE {
            t.esrt = e.table as u64;
        }
    }
    t
}

/// Where the SMBIOS structure table lives: (address, length, major, minor).
fn smbios_location(t: &Tables) -> Option<(u64, usize, u8, u8)> {
    if t.smbios_ep == 0 {
        return None;
    }
    // Safety: entry-point structures are at most 32 bytes.
    let ep = unsafe { core::slice::from_raw_parts(t.smbios_ep as *const u8, 32) };
    let (addr, len, major, minor) = if t.smbios3 {
        if &ep[..5] != b"_SM3_" {
            return None;
        }
        (rd64(ep, 16)?, rd32(ep, 12)? as usize, ep[7], ep[8])
    } else {
        if &ep[..4] != b"_SM_" {
            return None;
        }
        (rd32(ep, 24)? as u64, u16::from_le_bytes([ep[22], ep[23]]) as usize, ep[6], ep[7])
    };
    (addr != 0 && len > 0 && len <= MAX_SMBIOS).then_some((addr, len, major, minor))
}

// ---------------------------------------------------------------------------
// Memory map, page tables, hand-off.
// ---------------------------------------------------------------------------

/// Hands out zeroed pages from the loader's one allocation.
struct Bump {
    next: u64,
    end: u64,
}

impl Bump {
    fn pages(&mut self, n: u64) -> u64 {
        let p = self.next;
        self.next += n * PAGE;
        assert!(self.next <= self.end, "loader allocation too small");
        // Safety: inside the allocation, identity mapped by the firmware.
        unsafe { core::ptr::write_bytes(p as *mut u8, 0, (n * PAGE) as usize) };
        p
    }
}

fn pages_for(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(PAGE)
}

/// Highest end of memory worth direct-mapping, from a memory map.
fn highest_ram(map: &[u8], desc_size: usize) -> u64 {
    let mut top = 0u64;
    for d in map.chunks_exact(desc_size) {
        let t = rd32(d, 0).unwrap();
        // Loader/boot/runtime code and data, conventional memory, ACPI tables.
        if matches!(t, 1..=7 | 9 | 10) {
            let end = rd64(d, 8).unwrap().saturating_add(rd64(d, 24).unwrap().saturating_mul(PAGE));
            top = top.max(end);
        }
    }
    top
}

/// Map one 2 MiB page (uncached: device memory) at `va`, creating the upper levels as needed.
fn map_2m_uc(bump: &mut Bump, pml4: u64, va: u64, pa: u64) {
    let mut table = pml4 as *mut u64;
    for shift in [39u32, 30] {
        let idx = ((va >> shift) & 511) as usize;
        // Safety: `table` is a page-table page from the bump allocator.
        unsafe {
            if *table.add(idx) & 1 == 0 {
                *table.add(idx) = bump.pages(1) | 3;
            }
            table = (*table.add(idx) & 0x000f_ffff_ffff_f000) as *mut u64;
        }
    }
    // Safety: as above; PS | PCD | RW | P.
    unsafe { *table.add(((va >> 21) & 511) as usize) = pa | 0x93 };
}

fn map_page(bump: &mut Bump, pml4: u64, va: u64, pa: u64) {
    let mut table = pml4 as *mut u64;
    for shift in [39u32, 30, 21] {
        let idx = ((va >> shift) & 511) as usize;
        // Safety: `table` is a page-table page from the bump allocator.
        unsafe {
            if *table.add(idx) & 1 == 0 {
                *table.add(idx) = bump.pages(1) | 3;
            }
            table = (*table.add(idx) & 0x000f_ffff_ffff_f000) as *mut u64;
        }
    }
    // Safety: as above.
    unsafe { *table.add(((va >> 12) & 511) as usize) = pa | 3 };
}

// Position independent code that runs from the loader's own allocation: it
// must not live in the (soon unmapped) image.  Arguments (System V):
// rdi = hand-off pointer (passed through), rsi = CR3, rdx = kernel entry, rcx = GDT pointer.
core::arch::global_asm!(
    r#"
    .text
    .global pomelo_tramp_start
pomelo_tramp_start:
    cli
    /* Clearing PGE flushes global TLB entries the firmware may have left behind. */
    mov rax, cr4
    and rax, ~0x80
    mov cr4, rax
    mov cr3, rsi
    /* Progress squares 3 (new page tables active) and 4 (segments loaded): r8 = address of the
     * top-left pixel of square 3 (0 = no frame buffer), r9 = bytes per scan line. */
    test r8, r8
    jz 7f
    mov r10, r8
    mov r11d, 12
5:  mov rax, r10
    mov r12d, 12
6:  mov dword ptr [rax], -1
    add rax, 4
    dec r12d
    jnz 6b
    add r10, r9
    dec r11d
    jnz 5b
7:
    mov r13, rdx
    mov dx, 0x3f8
    mov al, '3'
    out dx, al
    mov rdx, r13
    lgdt [rcx]
    lea rax, [rip + 2f]
    push 0x08
    push rax
    retfq
2:  mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    test r8, r8
    jz 9f
    lea r10, [r8 + 64]
    mov r11d, 12
8:  mov rax, r10
    mov r12d, 12
4:  mov dword ptr [rax], -1
    add rax, 4
    dec r12d
    jnz 4b
    add r10, r9
    dec r11d
    jnz 8b
9:
    mov dx, 0x3f8
    mov al, '4'
    out dx, al
    mov rdx, r13
    jmp rdx
    .global pomelo_tramp_end
pomelo_tramp_end:
    nop
"#
);

unsafe extern "C" {
    static pomelo_tramp_start: u8;
    static pomelo_tramp_end: u8;
}

struct Gathered {
    fb: handoff::FbInfo,
    tables: Tables,
    smbios: Option<(u64, usize, u8, u8)>,
    boot_disk: handoff::BootDisk,
    secure_boot: i32,
    setup_mode: i32,
    cmdline: handoff::Handoff,
    stale_key_test: bool,
}

enum Fail {
    /// The memory map outgrew its buffer: retry with a larger one.
    MapTooSmall,
    Status(Status),
}

/// Build the hand-off allocation, take the final memory map, exit boot
/// services and jump into the kernel.  Returns only on failure.
fn finish(image: Handle, k: &Kernel, g: &Gathered, slack: usize) -> Fail {
    // A first look at the map sizes the allocation and the direct map.
    let (mut size, mut key, mut dsz, mut dver) = (0usize, 0usize, 0usize, 0u32);
    // Safety: a zero-sized call only reports the needed size.
    let st = unsafe { (bs().get_memory_map)(&mut size, null_mut(), &mut key, &mut dsz, &mut dver) };
    if st != BUFFER_TOO_SMALL {
        return Fail::Status(st);
    }
    if dsz < 40 || dsz > 4096 {
        say!("pomelo-efi: odd memory descriptor size {}", dsz);
        return Fail::Status(INVALID_PARAMETER);
    }
    let map_cap = (size + (slack + MAP_SLACK_BASE) * dsz + 7) & !7;
    // Page tables for the direct map need the highest RAM address: read it from a map copy in pool memory.
    let probe_cap = size + 16 * dsz;
    let mut probe = null_mut();
    let st = unsafe { allocate_pool(probe_cap, &mut probe) };
    if is_error(st) {
        return Fail::Status(st);
    }
    let mut psize = probe_cap;
    // Safety: `probe` has `probe_cap` bytes.
    let st = unsafe { (bs().get_memory_map)(&mut psize, probe, &mut key, &mut dsz, &mut dver) };
    if is_error(st) {
        return Fail::Status(st);
    }
    // Safety: the call filled `psize` bytes.
    let top = highest_ram(unsafe { core::slice::from_raw_parts(probe, psize) }, dsz);
    // Safety: allocated above.
    unsafe { (bs().free_pool)(probe) };
    // 4 GiB minimum: covers legacy low memory and keeps the loader's own (sub-4G) allocation mapped.
    let limit = ((top.max(4 * GIB)) + GIB - 1) / GIB * GIB;
    let limit = limit.min(MAX_DIRECT);
    let ngib = limit / GIB;

    let kpages = k.size / PAGE;
    let smbios_pages = g.smbios.map_or(0, |s| pages_for(s.1));
    let total = 3 // hand-off, GDT, trampoline
        + 3 // PML4, PDPT (direct), PDPT (kernel)
        + ngib + 2 // direct-map PDs, kernel PDs
        + 12 // frame buffer outside the RAM map: PDPT + PD for the identity and the direct-map alias
        + kpages / 512 + 4 // kernel PTs
        + pages_for(map_cap) + smbios_pages + 2;
    let chunk = match alloc_pages(ALLOCATE_MAX_ADDRESS, LOADER_DATA, total as usize, 0xffff_ffff) {
        Ok(a) => a,
        Err(s) => {
            say!("pomelo-efi: no memory below 4 GiB for the hand-off ({} KiB): status {:#x}", total * 4, s);
            return Fail::Status(s);
        }
    };
    let mut bump = Bump { next: chunk, end: chunk + total * PAGE };
    let ho_pa = bump.pages(1);
    let gdt_pa = bump.pages(1);
    let tramp_pa = bump.pages(1);
    let pml4 = bump.pages(1);
    let pdpt_lo = bump.pages(1);
    let pdpt_hi = bump.pages(1);
    // Direct map and identity map share one PDPT: 2 MiB pages, [0, limit).
    for gb in 0..ngib {
        let pd = bump.pages(1);
        // Safety: freshly zeroed pages from the bump allocator.
        unsafe {
            *(pdpt_lo as *mut u64).add(gb as usize) = pd | 3;
            for i in 0..512u64 {
                *(pd as *mut u64).add(i as usize) = (gb << 30 | i << 21) | 0x83;
            }
        }
    }
    // Safety: PML4 slots 0 (identity), 256 (PHYS_OFFSET direct map), 511 (kernel image).
    unsafe {
        *(pml4 as *mut u64) = pdpt_lo | 3;
        *(pml4 as *mut u64).add(256) = pdpt_lo | 3;
        *(pml4 as *mut u64).add(511) = pdpt_hi | 3;
    }
    // The frame buffer is device memory, usually far above RAM (a 64-bit BAR); the trampoline paints a progress square
    // through its address and the kernel's early console reaches it through `PHYS_OFFSET + base`: map it, or the first
    // access after the switch of page tables faults with nothing to report the fault.
    if g.fb.base != 0 {
        let fb_bytes = g.fb.size.max(g.fb.stride_px as u64 * g.fb.height as u64 * 4);
        let (start, end) = (g.fb.base & !((2 << 20) - 1), (g.fb.base + fb_bytes + (2 << 20) - 1) & !((2 << 20) - 1));
        let mut pa = start.max(limit);
        while pa < end {
            map_2m_uc(&mut bump, pml4, pa, pa);
            map_2m_uc(&mut bump, pml4, 0xffff_8000_0000_0000 + pa, pa);
            pa += 2 << 20;
        }
    }
    for seg in &k.segs[..k.nsegs] {
        if seg.vaddr < KERNEL_VMA {
            continue; // the 32-bit PVH stub: not needed here
        }
        let start = seg.vaddr & !(PAGE - 1);
        let end = (seg.vaddr + seg.memsz + PAGE - 1) & !(PAGE - 1);
        let mut va = start;
        while va < end {
            let pa = k.base + (seg.paddr & !(PAGE - 1)) - k.min_paddr + (va - start);
            map_page(&mut bump, pml4, va, pa);
            va += PAGE;
        }
    }
    // Flat 64-bit GDT: null, code (0x08), data (0x10), then the pseudo-descriptor.
    // Safety: the GDT page was zeroed by the bump allocator.
    unsafe {
        let gdt = gdt_pa as *mut u64;
        *gdt.add(1) = 0x00af_9a00_0000_ffff;
        *gdt.add(2) = 0x00cf_9200_0000_ffff;
        let ptr = (gdt_pa + 64) as *mut u8;
        (ptr as *mut u16).write_unaligned(3 * 8 - 1);
        (ptr.add(2) as *mut u64).write_unaligned(gdt_pa);
        let len = (&raw const pomelo_tramp_end as usize) - (&raw const pomelo_tramp_start as usize);
        assert!(len < PAGE as usize);
        core::ptr::copy_nonoverlapping(&raw const pomelo_tramp_start, tramp_pa as *mut u8, len);
    }
    let mmap_pa = bump.pages(pages_for(map_cap));
    let (smbios_pa, smbios_len) = match g.smbios {
        Some((addr, len, ..)) => {
            let pa = bump.pages(smbios_pages);
            // Safety: firmware table of `len` bytes, copied into our allocation.
            unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, pa as *mut u8, len) };
            (pa, len as u32)
        }
        None => (0, 0),
    };

    // The hand-off block (everything except the map fields, which need the final map).
    let mut h = g.cmdline;
    h.magic = handoff::MAGIC;
    h.version = handoff::VERSION;
    h.size = core::mem::size_of::<handoff::Handoff>() as u32;
    h.kernel_phys_base = k.base;
    h.kernel_size = k.size;
    h.chunk_base = chunk;
    h.chunk_size = total * PAGE;
    h.acpi_rsdp = g.tables.rsdp;
    h.acpi_revision = g.tables.rsdp_revision;
    h.smbios_table = smbios_pa;
    h.smbios_len = smbios_len;
    h.smbios_major = g.smbios.map_or(0, |s| s.2);
    h.smbios_minor = g.smbios.map_or(0, |s| s.3);
    h.fb = g.fb;
    h.boot_disk = g.boot_disk;
    h.secure_boot = g.secure_boot;
    h.setup_mode = g.setup_mode;
    // Safety: the system table is valid; the vendor string is NUL terminated UCS-2.
    unsafe {
        let st = &*SYSTEM_TABLE;
        h.system_table = st as *const _ as u64;
        h.esrt = g.tables.esrt;
        h.fw_revision = st.firmware_revision;
        h.uefi_revision = st.hdr.revision;
        let mut v = st.firmware_vendor;
        let mut i = 0;
        while !v.is_null() && *v != 0 && i < 63 {
            h.fw_vendor[i] = if *v < 0x80 { *v as u8 } else { b'?' };
            v = v.add(1);
            i += 1;
        }
    }

    say!(
        "pomelo-efi: kernel {} KiB at {:#x}, entry {:#x}; hand-off {} KiB at {:#x}; direct map {} GiB",
        k.size / 1024,
        k.base,
        k.entry,
        total * 4,
        chunk,
        ngib
    );

    // Safety: boot services still run, the frame buffer is mapped.
    unsafe { progress_mark(&g.fb, 0) };
    // Final map + ExitBootServices.  No boot service other than these two may run in
    // between: any allocation changes the map and invalidates its key.
    let mut tries = 0u32;
    loop {
        let mut size = map_cap;
        // Safety: `mmap_pa` has `map_cap` bytes.
        let st = unsafe { (bs().get_memory_map)(&mut size, mmap_pa as *mut u8, &mut key, &mut dsz, &mut dver) };
        if st == BUFFER_TOO_SMALL {
            // Nothing has been exited yet: give the allocation back and retry with more room.
            unsafe { (bs().free_pages)(chunk, total as usize) };
            return Fail::MapTooSmall;
        }
        if is_error(st) {
            return Fail::Status(st);
        }
        // Safety: boot services still run, the frame buffer is mapped.
        unsafe { progress_mark(&g.fb, 1) };
        h.mmap = mmap_pa;
        h.mmap_size = size as u64;
        h.mmap_desc_size = dsz as u64;
        h.mmap_desc_version = dver;
        h.exit_attempts = tries + 1;
        if tries == 0 && g.stale_key_test {
            // Test hook (`pomelo.stalekey` on the command line): an allocation changes the map,
            // so the key is stale and the first ExitBootServices must fail with INVALID_PARAMETER.
            let mut scratch = null_mut();
            // Safety: allocates and immediately frees a small pool block.
            unsafe {
                if !is_error(allocate_pool(64, &mut scratch)) {
                    (bs().free_pool)(scratch);
                }
            }
        }
        // Safety: `image` is our handle, `key` belongs to the map just fetched.
        let st = unsafe { (bs().exit_boot_services)(image, key) };
        if st == SUCCESS {
            break;
        }
        // A stale key (the map changed between the two calls, e.g. a timer event
        // allocated memory) is expected: fetch the map again and retry.
        tries += 1;
        if st != INVALID_PARAMETER || tries > 16 {
            return Fail::Status(st);
        }
    }

    // Boot services are gone: no more console output, no more firmware calls.
    // Safety: the firmware's identity map is still active.
    unsafe { progress_mark(&g.fb, 2) };
    // Safety: the block is in our allocation; the trampoline was copied above, and
    // the page tables map it (identity), the GDT, the hand-off block and the kernel.
    unsafe {
        core::arch::asm!("cli");
        (ho_pa as *mut handoff::Handoff).write(h);
        let sq3 = if g.fb.base != 0 && g.fb.height >= 260 && g.fb.width >= 128 && !splash::quiet() {
            g.fb.base + (200 * g.fb.stride_px as u64 + 2 + 3 * 16) * 4
        } else {
            0
        };
        let tramp: unsafe extern "sysv64" fn(u64, u64, u64, u64, u64, u64) -> ! = core::mem::transmute(tramp_pa as usize);
        tramp(ho_pa, pml4, k.entry, gdt_pa + 64, sq3, g.fb.stride_px as u64 * 4)
    }
}

/// COM1 (8N1, 115200) for the same stage markers as the squares, readable without a working
/// display: a VirtualBox "raw file" serial port or any terminal records them.
fn serial_init() {
    // Safety: legacy UART ports; harmless if absent.
    unsafe {
        out8(0x3f9, 0x00);
        out8(0x3fb, 0x80);
        out8(0x3f8, 0x01);
        out8(0x3f9, 0x00);
        out8(0x3fb, 0x03);
        out8(0x3fa, 0xc7);
        out8(0x3fc, 0x0b);
    }
}

unsafe fn out8(port: u16, v: u8) {
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack)) };
}

/// Does the firmware's `ConOut` variable list a serial device (ACPI PNP0501 or a UART messaging node)?
/// Then the firmware already mirrors the console to the UART.  Evaluated once.
fn console_on_serial() -> bool {
    static mut STATE: u8 = 0; // 0 unknown, 1 no, 2 yes
    // Safety: the loader is single threaded.
    unsafe {
        if STATE != 0 {
            return STATE == 2;
        }
        let mut serial = false;
        let st = SYSTEM_TABLE;
        if !st.is_null() && !(*st).runtime_services.is_null() {
            let mut name = [0u16; 7];
            for (i, c) in "ConOut".bytes().enumerate() {
                name[i] = c as u16;
            }
            let mut data = [0u8; 2048];
            let mut size = data.len();
            let rt = (*st).runtime_services;
            let s = ((*rt).get_variable)(name.as_ptr(), &GLOBAL_VARIABLE, null_mut(), &mut size, data.as_mut_ptr());
            if s == SUCCESS {
                let mut p = 0usize;
                while p + 4 <= size.min(data.len()) {
                    let (ty, sub) = (data[p], data[p + 1]);
                    let len = u16::from_le_bytes([data[p + 2], data[p + 3]]) as usize;
                    if len < 4 {
                        break;
                    }
                    if ty == 0x02 && sub == 0x01 && p + 8 <= size && data[p + 4..p + 8] == [0xd0, 0x41, 0x01, 0x05] {
                        serial = true; // ACPI _HID PNP0501
                    }
                    if ty == 0x03 && (sub == 0x0e || sub == 0x0f) {
                        // UART / UART-flow-control messaging nodes (vendor 0x0a nodes of the terminal types follow a UART)
                        serial = true;
                    }
                    p += len;
                }
            }
        }
        STATE = if serial { 2 } else { 1 };
        serial
    }
}

fn serial_puts(s: &[u8]) {
    for &b in s {
        // Safety: plain port writes; a missing UART just swallows them.
        unsafe { out8(0x3f8, b) };
    }
}

/// Paint square `n` of the boot progress row (see the kernel's `arch/earlyfb.rs`): the only way to
/// show how far a machine without a serial port got once boot services are gone.
///
/// # Safety
/// `fb` describes the firmware's linear frame buffer, which is mapped (identity) at this point.
unsafe fn progress_mark(fb: &handoff::FbInfo, n: u64) {
    serial_puts(&[b'[', b'L', b'0' + n as u8, b']', b'\n']);
    if splash::quiet() {
        return;
    }
    if fb.base == 0 || fb.height < 260 || fb.width < 64 {
        return;
    }
    let x0 = 2 + n * 16;
    for y in 200..212u64 {
        for x in x0..x0 + 12 {
            // Safety: inside the first rows of the frame buffer (checked above).
            unsafe { ((fb.base + (y * fb.stride_px as u64 + x) * 4) as *mut u32).write_volatile(0xffff_ffff) };
        }
    }
}

unsafe fn allocate_pool(size: usize, out: &mut *mut u8) -> Status {
    // AllocatePool is the 8th slot; declared as usize in the table to keep it short.
    type AllocPool = unsafe extern "efiapi" fn(u32, usize, *mut *mut u8) -> Status;
    // Safety: the slot holds the AllocatePool entry point.
    let f: AllocPool = unsafe { core::mem::transmute(bs().allocate_pool) };
    unsafe { f(LOADER_DATA, size, out) }
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: Handle, st: *mut SystemTable) -> Status {
    // Safety: single-threaded; set once.
    unsafe { SYSTEM_TABLE = st };
    serial_init();
    serial_puts(b"[pomelo-efi start]\n");
    // A 5-minute watchdog would reset the machine during a slow disk read.
    // Safety: valid call.
    unsafe { (bs().set_watchdog_timer)(0, 0, 0, null()) };
    splash::start();
    say!("pomelo-efi: Pomelo UEFI loader");
    match run(image) {
        Ok(()) => SUCCESS,
        Err(s) => {
            say!("pomelo-efi: boot failed (status {:#x})", s);
            s
        }
    }
}

/// Secure Boot: cmdline.txt counts only with a valid cmdline.txt.sig bound to this kernel;
/// load options are never used; otherwise the built-in default (empty) applies.
fn secure_cmdline(vol: &Volume, li: *const LoadedImage, h: &mut handoff::Handoff, khash: &[u8; 32]) {
    let mut ignored = false;
    // Safety: the loaded-image protocol is valid while boot services run.
    if unsafe { (*li).load_options_size } > 0 {
        say!("pomelo-efi: load options ignored (Secure Boot)");
        ignored = true;
    }
    if let Ok(m) = secure::read_file(vol, alloc_path("cmdline.txt").as_str(), secure::MAX_CMDLINE_FILE as u64) {
        if secure::has_key() && secure::check_cmdline(vol, khash, m.bytes()) {
            let mut raw = [0u8; 1024];
            raw[..m.bytes().len()].copy_from_slice(m.bytes());
            h.cmdline_source = handoff::CMDLINE_FILE;
            read_cmdline_rest(li, h, raw, m.bytes().len(), true);
            h.sb_flags |= handoff::SB_CMDLINE_SIGNED;
            say!("pomelo-efi: cmdline.txt signature VERIFIED, using it");
        } else {
            say!("pomelo-efi: cmdline.txt is not signed for this kernel: IGNORED, using the built-in default command line");
            ignored = true;
        }
    }
    if ignored {
        h.sb_flags |= handoff::SB_CMDLINE_IGNORED;
    }
}

/// Append `extra` (a blank-separated list of words) to the command line.
fn cmdline_append(h: &mut handoff::Handoff, extra: &str) {
    let mut n = h.cmdline_len as usize;
    for &b in extra.as_bytes() {
        if n + 1 >= handoff::CMDLINE_MAX - 1 {
            break;
        }
        if b == b' ' && (n == 0 || h.cmdline[n - 1] == b' ') {
            continue;
        }
        if n == 0 && b == b' ' {
            continue;
        }
        h.cmdline[n] = b;
        n += 1;
    }
    // Leading blank when the line was not empty and `extra` does not start with one.
    h.cmdline_len = n as u32;
    if h.cmdline_source == handoff::CMDLINE_NONE {
        h.cmdline_source = handoff::CMDLINE_FILE;
    }
}

const SAFE_ARGS: &str = " pomelo.nogpu=1 pomelo.noaccel=1";
const SAFEST_ARGS: &str = " pomelo.nogpu=1 pomelo.noaccel=1 xsave=off nosmp";
const VERBOSE_ARGS: &str = " deskdebug=1 pci.verbose=1";

/// Three-second boot menu on the firmware console (keys 1-4; Enter or no key = default).  A file `\EFI\pomelo\safe.flag`
/// on the ESP makes "safe graphics" the default (desk-session writes it after the desktop failed to start; delete the file
/// to go back).  Not shown (and cmdline.txt stays authoritative) with Secure Boot on.  Returns the entry taken.
fn boot_menu(vol: &Volume, h: &mut handoff::Handoff) {
    let st = unsafe { SYSTEM_TABLE };
    let flag = vol.file(alloc_path("safe.flag").as_str()).is_ok();
    let mut choice: u8 = if flag { 2 } else { 1 };
    let conin = unsafe { (*st).con_in };
    // Boot splash up: the menu does not scribble over the logo.  A key within 1 s ends the splash and shows the text menu
    // below; no key takes the default entry (safe.flag aware) without any text.
    if !conin.is_null() && splash::quiet() {
        splash::key_window(1000);
    }
    if conin.is_null() {
        say!("pomelo-efi: no console input: boot entry {}", choice);
    } else if splash::quiet() {
        say!("pomelo-efi: boot splash, no key pressed");
    } else {
        say!("");
        say!("  Pomelo boot menu   (press a key within 3 seconds)");
        say!("   1  Normal{}", if choice == 1 { "   <- default" } else { "" });
        say!("   2  Safe graphics  (firmware frame buffer only, software rendering){}", if choice == 2 { "   <- default (safe.flag on the ESP)" } else { "" });
        say!("   3  Verbose        (desktop debug logging, PCI inventory)");
        say!("   4  Safest         (as 2, plus 1 CPU and no AVX state)");
        let mut key = InputKey { scan_code: 0, unicode_char: 0 };
        'wait: for _ in 0..60 {
            // Safety: ConIn is the firmware's SimpleTextInput; Stall is a boot service.
            unsafe {
                while ((*conin).read_key_stroke)(conin, &mut key) == SUCCESS {
                    match key.unicode_char as u8 {
                        b'1' => choice = 1,
                        b'2' | b's' | b'S' => choice = 2,
                        b'3' | b'v' | b'V' => choice = 3,
                        b'4' => choice = 4,
                        _ => {}
                    }
                    if matches!(key.unicode_char, 0x31..=0x34 | 0x0d | 0x53 | 0x73 | 0x56 | 0x76) {
                        break 'wait;
                    }
                }
                (bs().stall)(50_000);
            }
        }
    }
    match choice {
        2 => cmdline_append(h, SAFE_ARGS),
        3 => cmdline_append(h, VERBOSE_ARGS),
        4 => cmdline_append(h, SAFEST_ARGS),
        _ => {}
    }
    say!("pomelo-efi: boot entry {} ({})", choice, ["", "normal", "safe graphics", "verbose", "safest"][choice as usize]);
}

fn cmdline_has(h: &handoff::Handoff, word: &[u8]) -> bool {
    h.cmdline[..h.cmdline_len as usize].split(|&b| b == b' ').any(|w| w == word)
}

fn run(image: Handle) -> Result<(), Status> {
    let (vol, li) = Volume::open(image)?;
    // Safety: all-zero is a valid bit pattern for this plain-data struct.
    let mut cmd: handoff::Handoff = unsafe { core::mem::zeroed() };
    let secure_boot = read_u8_variable("SecureBoot");
    let setup_mode = read_u8_variable("SetupMode");
    // Unknown (-1) counts as on: fail closed.
    let secure = secure_boot != 0;
    say!("pomelo-efi: SecureBoot={} SetupMode={}", secure_boot, setup_mode);
    secure::enroll_if_requested(&vol, setup_mode);
    let (shim, shim_off) = secure::shim_state();
    say!(
        "pomelo-efi: shim: {}",
        match (shim, shim_off) {
            (false, _) => "ShimLock protocol absent (not started by shim)",
            (true, false) => "ShimLock protocol present (started by shim), MokSBState: validation on",
            (true, true) => "ShimLock protocol present, MokSBState: signature validation DISABLED in MokManager",
        }
    );
    if shim {
        cmd.sb_flags |= handoff::SB_SHIM;
    }
    if shim_off {
        cmd.sb_flags |= handoff::SB_SHIM_VALIDATION_OFF;
    }

    if let Ok(f) = vol.file(alloc_path("kernel.elf").as_str()) {
        splash::begin_kernel(f.size().unwrap_or(0));
    }
    // With Secure Boot on (or a key present and a signature next to the kernel) the kernel file
    // is read ONCE into memory, verified, and loaded from that very buffer (no re-read after the check).
    let sig_exists = vol.file(alloc_path("kernel.elf.sig").as_str()).is_ok();
    let kmem = if secure || (secure::has_key() && sig_exists) {
        match secure::read_kernel(&vol) {
            Ok(m) => Some(m),
            Err(s) => {
                say!("pomelo-efi: cannot read kernel.elf: status {:#x}", s);
                return Err(s);
            }
        }
    } else {
        None
    };
    let khash = kmem.as_ref().map(|m| secure::kernel_hash(m.bytes()));
    let mut verified = false;
    if let Some(kh) = &khash {
        if !secure::has_key() {
            if secure {
                say!("pomelo-efi: Secure Boot is on and this loader has no kernel key: refusing to boot (build with a key, see docs/secure-boot.md)");
                return Err(SECURITY_VIOLATION);
            }
        } else {
            verified = secure::check_kernel(&vol, kh);
            say!("pomelo-efi: kernel signature: {}", if verified { "VERIFIED (kernel.elf matches kernel.elf.sig)" } else { "INVALID or missing" });
            if secure && !verified {
                say!("pomelo-efi: Secure Boot is on and kernel.elf is not signed by the embedded key: refusing to boot");
                return Err(SECURITY_VIOLATION);
            }
        }
    }
    if verified {
        cmd.sb_flags |= handoff::SB_KERNEL_VERIFIED;
    }
    if secure {
        secure_cmdline(&vol, li, &mut cmd, khash.as_ref().unwrap());
    } else {
        read_cmdline(&vol, li, &mut cmd);
        boot_menu(&vol, &mut cmd);
    }
    if !splash::wanted(&cmd.cmdline[..cmd.cmdline_len as usize]) {
        splash::stop();
    }
    let log_on = !cmdline_has(&cmd, b"pomelo.nolog=1");
    if log_on {
        write_boot_logs(image, true);
    }
    let kernel = load_kernel(&vol, kmem.as_ref().map(|m| m.bytes()))?;
    splash::kernel_read_done();
    drop(kmem);
    drop(vol);
    splash::hand_over(&mut cmd);

    let fb = find_framebuffer();
    let tables = find_tables();
    let smbios = smbios_location(&tables);
    let g = Gathered {
        fb,
        smbios,
        boot_disk: find_boot_disk(li),
        secure_boot,
        setup_mode,
        tables,
        stale_key_test: cmdline_has(&cmd, b"pomelo.stalekey"),
        cmdline: cmd,
    };
    say!(
        "pomelo-efi: GOP {}x{} stride {} format {} at {:#x}; ACPI rsdp {:#x} (v{}); SMBIOS {}; SecureBoot={} SetupMode={}; cmdline \"{}\"",
        g.fb.width,
        g.fb.height,
        g.fb.stride_px,
        g.fb.format,
        g.fb.base,
        g.tables.rsdp,
        g.tables.rsdp_revision,
        if g.smbios.is_some() { "found" } else { "none" },
        g.secure_boot,
        g.setup_mode,
        core::str::from_utf8(&g.cmdline.cmdline[..g.cmdline.cmdline_len as usize]).unwrap_or("?")
    );
    if log_on {
        say!("pomelo-efi: kernel loaded, leaving boot services (log \\POMELO.LOG on the ESP)");
        write_boot_logs(image, false);
    }
    for attempt in 0..4 {
        match finish(image, &kernel, &g, 64 << attempt) {
            Fail::MapTooSmall => say!("pomelo-efi: memory map grew, retrying with a larger buffer"),
            Fail::Status(s) => {
                say!("pomelo-efi: ExitBootServices path failed: {:#x}", s);
                return Err(s);
            }
        }
    }
    Err(BUFFER_TOO_SMALL)
}
