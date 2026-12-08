// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel command line: `touch=<kind>,i2c<N>,<addr>[,irq=gpio<M>][,swap][,invx][,invy][,size=WxH][,raw=WxH][,cal=a:b:c:d:e:f:div]`
//! with kind `goodix` or `ft5x06`; the same options may also be given as separate words `touch.swap=1`, `touch.invx=1`,
//! `touch.invy=1`, `touch.size=800x480`, `touch.raw=..`, `touch.cal=..`.  `touch.mock=goodix|ft5x06` selects the test-only mock
//! controller (bus and address default to i2c0 / the usual address).
use crate::transform::{Affine, Transform};
use alloc::string::String;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Goodix,
    Ft5x06,
}

impl Kind {
    pub fn default_addr(self) -> u16 {
        match self {
            Kind::Goodix => 0x5d,
            Kind::Ft5x06 => 0x38,
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "goodix" | "gt911" | "gt9xx" | "goodix,gt911" => Some(Kind::Goodix),
            "ft5x06" | "ft5406" | "ft5426" | "edt-ft5406" | "focaltech" => Some(Kind::Ft5x06),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub kind: Kind,
    pub bus: u32,
    pub addr: u16,
    pub irq_gpio: Option<u32>,
    pub swap: bool,
    pub invx: bool,
    pub invy: bool,
    pub size: Option<(u32, u32)>,
    /// Raw range override (max x, max y) when the controller does not tell.
    pub raw: Option<(u32, u32)>,
    pub cal: Option<Affine>,
    pub mock: bool,
}

impl Spec {
    pub fn transform(&self, raw_x_max: u32, raw_y_max: u32) -> Transform {
        let (rx, ry) = self.raw.unwrap_or((raw_x_max, raw_y_max));
        let mut t = Transform::new(rx, ry);
        t.swap_xy = self.swap;
        t.invert_x = self.invx;
        t.invert_y = self.invy;
        if let Some((w, h)) = self.size {
            t.out_w = w;
            t.out_h = h;
        }
        t.cal = self.cal;
        t
    }
}

fn num(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) { u64::from_str_radix(h, 16).ok() } else { s.parse().ok() }
}

fn dims(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once('x')?;
    let (w, h) = (num(w)? as u32, num(h)? as u32);
    if w == 0 || h == 0 || w > 65535 || h > 65535 { None } else { Some((w, h)) }
}

fn flag(v: &str) -> bool {
    !matches!(v, "0" | "n" | "no" | "off" | "false")
}

/// Scan the whole command line.  `None`: no touch argument at all; `Some(Err)`: a malformed one.
pub fn parse_cmdline(cmdline: &str) -> Option<Result<Spec, String>> {
    let mut main: Option<&str> = None;
    let mut mock: Option<&str> = None;
    for w in cmdline.split_ascii_whitespace() {
        if let Some(v) = w.strip_prefix("touch=") {
            main = Some(v);
        } else if let Some(v) = w.strip_prefix("touch.mock=") {
            mock = Some(v);
        }
    }
    if main.is_none() && mock.is_none() {
        return None;
    }
    let mut sp = Spec { kind: Kind::Goodix, bus: 0, addr: 0, irq_gpio: None, swap: false, invx: false, invy: false, size: None, raw: None, cal: None, mock: false };
    let mut addr: Option<u16> = None;
    let opts = |k: &str, v: &str, sp: &mut Spec| -> Result<(), String> {
        match k {
            "swap" => sp.swap = flag(v),
            "invx" => sp.invx = flag(v),
            "invy" => sp.invy = flag(v),
            "size" => sp.size = Some(dims(v).ok_or_else(|| alloc::format!("bad size {v}"))?),
            "raw" => sp.raw = Some(dims(v).ok_or_else(|| alloc::format!("bad raw {v}"))?),
            "cal" => sp.cal = Some(Affine::parse(v).ok_or_else(|| alloc::format!("bad cal {v}"))?),
            _ => return Err(alloc::format!("unknown option {k}")),
        }
        Ok(())
    };
    let res: Result<(), String> = (|| {
        if let Some(m) = mock {
            sp.kind = Kind::parse(m).ok_or_else(|| alloc::format!("bad touch.mock {m}"))?;
            sp.mock = true;
        }
        if let Some(m) = main {
            let mut it = m.split(',');
            let kind = it.next().unwrap_or("");
            sp.kind = Kind::parse(kind).ok_or_else(|| alloc::format!("unknown controller {kind}"))?;
            for item in it {
                if let Some(b) = item.strip_prefix("i2c") {
                    sp.bus = num(b).filter(|&n| n < 64).ok_or_else(|| alloc::format!("bad bus {item}"))? as u32;
                } else if let Some(g) = item.strip_prefix("irq=") {
                    let g = g.strip_prefix("gpio").unwrap_or(g);
                    sp.irq_gpio = Some(num(g).filter(|&n| n < 1024).ok_or_else(|| alloc::format!("bad irq {item}"))? as u32);
                } else if item.starts_with("0x") || item.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    addr = Some(num(item).filter(|&n| n <= 0x3ff).ok_or_else(|| alloc::format!("bad address {item}"))? as u16);
                } else {
                    let (k, v) = item.split_once('=').unwrap_or((item, "1"));
                    opts(k, v, &mut sp)?;
                }
            }
        }
        for w in cmdline.split_ascii_whitespace() {
            if let Some(r) = w.strip_prefix("touch.") {
                if let Some((k, v)) = r.split_once('=') {
                    if k != "mock" {
                        opts(k, v, &mut sp)?;
                    }
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        return Some(Err(e));
    }
    sp.addr = addr.unwrap_or(sp.kind.default_addr());
    Some(Ok(sp))
}
