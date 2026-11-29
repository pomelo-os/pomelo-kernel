// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! HID report descriptor parser (the part of Linux's hid-core that matters for input devices).
//!
//! It produces a flat list of fields with everything a consumer needs: where the bits are,
//! the usages, the logical and physical ranges and the unit, and the collection each field sits
//! in.  Descriptors come from devices and are untrusted: the parser never panics, never loops
//! forever, and bounds what it allocates (`MAX_FIELDS`, `MAX_USAGES`, `MAX_REPORT_BITS`).
//!
//! The USB HID driver (`usb/hid.rs`) has its own smaller parser tied to its report layout; this
//! one is used by HID over I2C, which needs collections for multitouch.

use alloc::vec::Vec;

pub const MAX_FIELDS: usize = 512;
pub const MAX_USAGES: usize = 1024;
pub const MAX_REPORT_BITS: u32 = 1 << 16;
const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 1 << 16;

pub const INPUT: u8 = 0;
pub const OUTPUT: u8 = 1;
pub const FEATURE: u8 = 2;

pub const PAGE_GENERIC_DESKTOP: u16 = 0x01;
pub const PAGE_KEYBOARD: u16 = 0x07;
pub const PAGE_LED: u16 = 0x08;
pub const PAGE_BUTTON: u16 = 0x09;
pub const PAGE_CONSUMER: u16 = 0x0c;
pub const PAGE_DIGITIZER: u16 = 0x0d;

#[derive(Clone, Debug, Default)]
pub struct Field {
    pub kind: u8,
    pub report_id: u8,
    /// Bit offset inside the report payload (after the report-id byte).
    pub bit_off: u32,
    pub size: u32,
    pub count: u32,
    /// Main item flags: bit 0 constant, bit 1 variable, bit 2 relative.
    pub flags: u32,
    /// `page << 16 | usage` for each of the first `count` entries (the last one repeats).
    pub usages: Vec<u32>,
    pub lmin: i32,
    pub lmax: i32,
    pub pmin: i32,
    pub pmax: i32,
    pub unit: u32,
    pub unit_exp: i32,
    /// Index of the innermost collection (into `Descriptor::collections`).
    pub collection: usize,
}

impl Field {
    pub fn variable(&self) -> bool {
        self.flags & 2 != 0
    }
    pub fn relative(&self) -> bool {
        self.flags & 4 != 0
    }
    /// Usage of entry `i` (the last usage applies to every entry past the list).
    pub fn usage(&self, i: u32) -> u32 {
        self.usages.get(i as usize).or(self.usages.last()).copied().unwrap_or(0)
    }
    pub fn signed(&self) -> bool {
        self.lmin < 0
    }
}

#[derive(Clone, Debug, Default)]
pub struct Collection {
    /// `page << 16 | usage` (0 if the descriptor gave none).
    pub usage: u32,
    pub ctype: u8,
    pub parent: Option<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct Descriptor {
    pub fields: Vec<Field>,
    pub collections: Vec<Collection>,
    pub has_ids: bool,
    /// `(kind, report id, payload bits)`.
    pub sizes: Vec<(u8, u8, u32)>,
}

impl Descriptor {
    /// Payload size in bits of a report.
    pub fn bits(&self, kind: u8, id: u8) -> u32 {
        self.sizes.iter().find(|s| s.0 == kind && s.1 == id).map_or(0, |s| s.2)
    }

    /// Bytes of a report as transferred, including the id byte when the descriptor uses ids.
    pub fn report_bytes(&self, kind: u8, id: u8) -> usize {
        (self.bits(kind, id) as usize).div_ceil(8) + self.has_ids as usize
    }

    /// The application collection (outermost) that contains collection `c`.
    pub fn application(&self, mut c: usize) -> usize {
        let mut n = 0;
        while let Some(p) = self.collections.get(c).and_then(|x| x.parent) {
            c = p;
            n += 1;
            if n > MAX_DEPTH {
                break;
            }
        }
        c
    }

    pub fn fields_of(&self, kind: u8) -> impl Iterator<Item = &Field> {
        self.fields.iter().filter(move |f| f.kind == kind)
    }
}

/// `size` bits at bit `off` of `data` as an unsigned number; `None` if they are not all there.
pub fn get_bits(data: &[u8], off: u32, size: u32) -> Option<u32> {
    if size == 0 || size > 32 {
        return None;
    }
    let end = off.checked_add(size)? as usize;
    if end > data.len() * 8 {
        return None;
    }
    let mut v = 0u64;
    let first = (off / 8) as usize;
    let last = (end - 1) / 8;
    for (i, b) in data[first..=last].iter().enumerate() {
        v |= (*b as u64) << (8 * i);
    }
    v >>= off % 8;
    Some((v & ((1u64 << size) - 1)) as u32)
}

pub fn sign_extend(v: u32, bits: u32) -> i32 {
    if bits == 0 || bits >= 32 {
        return v as i32;
    }
    ((v << (32 - bits)) as i32) >> (32 - bits)
}

#[derive(Clone, Copy, Default)]
struct Global {
    page: u16,
    lmin: i32,
    lmax: i32,
    pmin: i32,
    pmax: i32,
    exp: i32,
    unit: u32,
    size: u32,
    count: u32,
    id: u8,
}

/// Decode the unit exponent nibble (two's complement, 4 bits).
fn exponent(v: u32) -> i32 {
    sign_extend(v & 0xf, 4)
}

pub fn parse(d: &[u8]) -> Option<Descriptor> {
    let mut out = Descriptor::default();
    let mut g = Global::default();
    let mut stack: Vec<Global> = Vec::new();
    let mut usages: Vec<u32> = Vec::new();
    let (mut umin, mut umax): (Option<u32>, Option<u32>) = (None, None);
    let mut open: Vec<usize> = Vec::new();
    let mut pos = 0;
    let mut items = 0;
    while pos < d.len() {
        items += 1;
        if items > MAX_ITEMS {
            return None;
        }
        let b = d[pos];
        if b == 0xfe {
            // Long item: skip it.
            let n = *d.get(pos + 1)? as usize;
            pos += 3 + n;
            continue;
        }
        let len = match b & 3 {
            3 => 4,
            n => n as usize,
        };
        if pos + 1 + len > d.len() {
            return None; // truncated
        }
        let mut raw = 0u32;
        for i in 0..len {
            raw |= (d[pos + 1 + i] as u32) << (8 * i);
        }
        let signed = sign_extend(raw, 8 * len as u32);
        let (ty, tag) = ((b >> 2) & 3, b >> 4);
        pos += 1 + len;
        match ty {
            // Main items.
            0 => {
                match tag {
                    0x8 | 0x9 | 0xb => {
                        let kind = match tag {
                            0x8 => INPUT,
                            0x9 => OUTPUT,
                            _ => FEATURE,
                        };
                        let total = g.size.saturating_mul(g.count);
                        let idx = match out.sizes.iter().position(|s| s.0 == kind && s.1 == g.id) {
                            Some(i) => i,
                            None => {
                                if out.sizes.len() >= 64 {
                                    return None;
                                }
                                out.sizes.push((kind, g.id, 0));
                                out.sizes.len() - 1
                            }
                        };
                        let off = out.sizes[idx].2;
                        let new = off.saturating_add(total);
                        if new > MAX_REPORT_BITS {
                            return None;
                        }
                        out.sizes[idx].2 = new;
                        let variable = raw & 2 != 0;
                        // Expand the usage range of an array or a variable field without explicit usages.
                        let mut us = usages.clone();
                        if let (Some(lo), Some(hi)) = (umin, umax) {
                            if us.is_empty() && hi >= lo {
                                us.extend((lo..=hi).take(MAX_USAGES));
                            }
                        }
                        let valid = g.size > 0 && g.size <= 32 && g.count > 0 && g.count <= 4096 && raw & 1 == 0 || (raw & 1 != 0 && false);
                        if valid && out.fields.len() < MAX_FIELDS {
                            let take = if variable { g.count.min(MAX_USAGES as u32) as usize } else { MAX_USAGES };
                            us.truncate(take);
                            let usage_page = (g.page as u32) << 16;
                            let us: Vec<u32> = us.into_iter().map(|u| if u >> 16 != 0 { u } else { usage_page | u }).collect();
                            out.fields.push(Field {
                                kind,
                                report_id: g.id,
                                bit_off: off,
                                size: g.size,
                                count: g.count,
                                flags: raw,
                                usages: us,
                                lmin: g.lmin,
                                lmax: g.lmax,
                                pmin: g.pmin,
                                pmax: g.pmax,
                                unit: g.unit,
                                unit_exp: g.exp,
                                collection: open.last().copied().unwrap_or(usize::MAX),
                            });
                        }
                    }
                    0xa => {
                        if open.len() >= MAX_DEPTH || out.collections.len() >= 256 {
                            return None;
                        }
                        let usage = usages.first().copied().map(|u| if u >> 16 != 0 { u } else { (g.page as u32) << 16 | u }).unwrap_or(0);
                        out.collections.push(Collection { usage, ctype: raw as u8, parent: open.last().copied() });
                        open.push(out.collections.len() - 1);
                    }
                    0xc => {
                        open.pop()?;
                    }
                    _ => {}
                }
                // Local items do not survive a main item.
                usages.clear();
                umin = None;
                umax = None;
            }
            // Global items.
            1 => match tag {
                0x0 => g.page = raw as u16,
                0x1 => g.lmin = signed,
                0x2 => {
                    // A maximum with a negative-looking value in an unsigned field (e.g. 0xff in
                    // one byte is really 255): treat it as unsigned when the minimum is not negative.
                    g.lmax = if g.lmin >= 0 && signed < 0 { raw as i32 } else { signed };
                }
                0x3 => g.pmin = signed,
                0x4 => g.pmax = signed,
                0x5 => g.exp = exponent(raw),
                0x6 => g.unit = raw,
                0x7 => g.size = raw,
                0x8 => {
                    if raw == 0 || raw > 255 {
                        return None;
                    }
                    g.id = raw as u8;
                    out.has_ids = true;
                }
                0x9 => g.count = raw,
                0xa => {
                    if stack.len() >= MAX_DEPTH {
                        return None;
                    }
                    stack.push(g);
                }
                0xb => g = stack.pop()?,
                _ => {}
            },
            // Local items.
            2 => match tag {
                0x0 => {
                    if usages.len() < MAX_USAGES {
                        usages.push(if len == 4 { raw } else { raw & 0xffff });
                    }
                }
                0x1 => umin = Some(if len == 4 { raw } else { (g.page as u32) << 16 | raw & 0xffff }),
                0x2 => umax = Some(if len == 4 { raw } else { (g.page as u32) << 16 | raw & 0xffff }),
                _ => {}
            },
            _ => {}
        }
    }
    if !open.is_empty() {
        return None; // unbalanced collections
    }
    Some(out)
}
