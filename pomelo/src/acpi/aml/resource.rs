// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Decoder for `_CRS`/`_PRS` resource templates.

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum Resource {
    /// Legacy IRQ descriptor: bit n of `mask` = IRQ n.
    Irq { mask: u16, edge: bool, active_low: bool, shared: bool },
    ExtIrq { irqs: Vec<u32>, edge: bool, active_low: bool, shared: bool, wake: bool },
    Dma { mask: u8 },
    Io { min: u16, max: u16, len: u16 },
    Mem { min: u64, len: u64, write: bool },
    /// Address space descriptor: `kind` 0 memory, 1 I/O, 2 bus numbers.
    Address { kind: u8, min: u64, max: u64, len: u64, translation: u64 },
    /// `polarity`: interrupt 0 active high, 1 active low, 2 both edges; `io_restrict`: GpioIo 0 none,
    /// 1 input only, 2 output only, 3 preserve.  `debounce` in 10 us units, `drive` in 10 uA units.
    Gpio { interrupt: bool, pins: Vec<u16>, source: String, edge: bool, active_low: bool, shared: bool, wake: bool, pull: u8, polarity: u8, io_restrict: u8, debounce: u16, drive: u16 },
    I2c { addr: u16, speed: u32, ten_bit: bool, slave: bool, source: String },
    /// `three_wire`/`cs_high`/`slave` from the type specific flags.
    Spi { speed: u32, bits: u8, phase: u8, polarity: u8, select: u16, source: String, three_wire: bool, cs_high: bool, slave: bool },
    Uart { baud: u32, source: String },
    Vendor(u8),
}

fn rd(b: &[u8], o: usize, n: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(n)?)?;
    Some(s.iter().enumerate().fold(0u64, |a, (i, x)| a | (*x as u64) << (8 * i)))
}

fn cstr(b: &[u8], o: usize) -> String {
    let Some(s) = b.get(o..) else { return String::new() };
    let e = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..e]).into_owned()
}

/// Decode a template; malformed descriptors end the walk (the ones already decoded are kept).
pub fn parse(b: &[u8]) -> Vec<Resource> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < b.len() && out.len() < 256 {
        let t = b[p];
        if t & 0x80 == 0 {
            let len = (t & 7) as usize;
            let Some(d) = b.get(p + 1..p + 1 + len) else { break };
            match (t >> 3) & 0xf {
                0x4 if len >= 2 => {
                    let mask = rd(d, 0, 2).unwrap_or(0) as u16;
                    let f = d.get(2).copied().unwrap_or(1);
                    out.push(Resource::Irq { mask, edge: f & 1 != 0, active_low: f & 8 != 0, shared: f & 0x10 != 0 });
                }
                0x5 if len >= 1 => out.push(Resource::Dma { mask: d[0] }),
                0x8 if len >= 7 => {
                    let (min, max, l) = (rd(d, 1, 2).unwrap_or(0) as u16, rd(d, 3, 2).unwrap_or(0) as u16, d[6] as u16);
                    out.push(Resource::Io { min, max, len: l });
                }
                0x9 if len >= 3 => out.push(Resource::Io { min: rd(d, 0, 2).unwrap_or(0) as u16, max: rd(d, 0, 2).unwrap_or(0) as u16, len: d[2] as u16 }),
                0xf => break,
                _ => {}
            }
            p += 1 + len;
            continue;
        }
        let len = match rd(b, p + 1, 2) {
            Some(l) => l as usize,
            None => break,
        };
        let Some(d) = b.get(p + 3..p + 3 + len) else { break };
        match t & 0x7f {
            0x01 if len >= 9 => {
                let (min, l) = ((rd(d, 1, 2).unwrap_or(0)) << 8, rd(d, 7, 2).unwrap_or(0) << 8);
                out.push(Resource::Mem { min, len: l, write: d[0] & 1 != 0 });
            }
            0x05 if len >= 17 => out.push(Resource::Mem { min: rd(d, 1, 4).unwrap_or(0), len: rd(d, 13, 4).unwrap_or(0), write: d[0] & 1 != 0 }),
            0x06 if len >= 9 => out.push(Resource::Mem { min: rd(d, 1, 4).unwrap_or(0), len: rd(d, 5, 4).unwrap_or(0), write: d[0] & 1 != 0 }),
            0x07 | 0x08 | 0x0a if len >= 5 => {
                let w = match t & 0x7f {
                    0x07 => 4,
                    0x08 => 2,
                    _ => 8,
                };
                if len >= 3 + 5 * w {
                    let f = |i: usize| rd(d, 3 + i * w, w).unwrap_or(0);
                    out.push(Resource::Address { kind: d[0], min: f(1), max: f(2), len: f(4), translation: f(3) });
                }
            }
            0x0b if len >= 53 => out.push(Resource::Address {
                kind: d[0],
                min: rd(d, 12, 8).unwrap_or(0),
                max: rd(d, 20, 8).unwrap_or(0),
                len: rd(d, 36, 8).unwrap_or(0),
                translation: rd(d, 28, 8).unwrap_or(0),
            }),
            0x09 if len >= 6 => {
                let f = d[0];
                let n = (d[1] as usize).min((len - 2) / 4);
                let irqs = (0..n).map(|i| rd(d, 2 + 4 * i, 4).unwrap_or(0) as u32).collect();
                out.push(Resource::ExtIrq { irqs, edge: f & 2 != 0, active_low: f & 4 != 0, shared: f & 8 != 0, wake: f & 0x10 != 0 });
            }
            0x0c if len >= 21 => {
                // Offsets are relative to the start of the descriptor, header included.
                let full = &b[p..p + 3 + len];
                let ty = full[4];
                let flags = rd(full, 7, 2).unwrap_or(0);
                let pull = full[9];
                let pin_off = rd(full, 14, 2).unwrap_or(0) as usize;
                let src_off = rd(full, 17, 2).unwrap_or(0) as usize;
                let mut pins = Vec::new();
                let mut q = pin_off;
                while q + 2 <= src_off && q + 2 <= full.len() && pins.len() < 64 {
                    pins.push(rd(full, q, 2).unwrap_or(0) as u16);
                    q += 2;
                }
                let pol = (flags >> 1) & 3;
                out.push(Resource::Gpio {
                    interrupt: ty == 0,
                    pins,
                    source: cstr(full, src_off),
                    edge: flags & 1 != 0,
                    active_low: pol == 1,
                    shared: flags & 8 != 0,
                    wake: flags & 0x10 != 0,
                    pull,
                    polarity: pol as u8,
                    io_restrict: (flags & 3) as u8,
                    debounce: rd(full, 12, 2).unwrap_or(0) as u16,
                    drive: rd(full, 10, 2).unwrap_or(0) as u16,
                });
            }
            0x0e if len >= 12 => {
                let full = &b[p..p + 3 + len];
                let ty = full[5];
                let gflags = full[6];
                let tflags = rd(full, 7, 2).unwrap_or(0);
                let dlen = rd(full, 10, 2).unwrap_or(0) as usize;
                let src = cstr(full, 12 + dlen);
                match ty {
                    1 if dlen >= 6 => out.push(Resource::I2c {
                        speed: rd(full, 12, 4).unwrap_or(0) as u32,
                        addr: rd(full, 16, 2).unwrap_or(0) as u16,
                        ten_bit: tflags & 1 != 0,
                        slave: gflags & 1 != 0,
                        source: src,
                    }),
                    2 if dlen >= 9 => out.push(Resource::Spi {
                        speed: rd(full, 12, 4).unwrap_or(0) as u32,
                        bits: full[16],
                        phase: full[17],
                        polarity: full[18],
                        select: rd(full, 19, 2).unwrap_or(0) as u16,
                        source: src,
                        three_wire: tflags & 1 != 0,
                        cs_high: tflags & 2 != 0,
                        slave: gflags & 1 != 0,
                    }),
                    3 if dlen >= 4 => out.push(Resource::Uart { baud: rd(full, 12, 4).unwrap_or(0) as u32, source: src }),
                    _ => out.push(Resource::Vendor(0x0e)),
                }
            }
            other => out.push(Resource::Vendor(other)),
        }
        p += 3 + len;
    }
    out
}
