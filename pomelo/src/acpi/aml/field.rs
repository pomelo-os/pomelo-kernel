// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Fields and operation regions.

use super::*;

pub(crate) fn get_bits(buf: &[u8], pos: u64, n: u32) -> u64 {
    let mut v = 0u64;
    for i in 0..n as u64 {
        let bit = pos + i;
        let byte = buf.get((bit / 8) as usize).copied().unwrap_or(0);
        v |= (((byte >> (bit % 8)) & 1) as u64) << i;
    }
    v
}

pub(crate) fn set_bits(buf: &mut [u8], pos: u64, n: u32, v: u64) {
    for i in 0..n as u64 {
        let bit = pos + i;
        if let Some(byte) = buf.get_mut((bit / 8) as usize) {
            let m = 1u8 << (bit % 8);
            if (v >> i) & 1 != 0 {
                *byte |= m;
            } else {
                *byte &= !m;
            }
        }
    }
}

/// How a field is reached.
enum Route {
    Region(NodeId),
    Index { index: NodeId, data: NodeId },
    Bank { region: NodeId, bank: NodeId, val: u64 },
}

impl Interp {
    fn field_desc(&self, id: NodeId) -> Option<(Route, FieldInfo)> {
        Some(match self.kind(id)? {
            Kind::Field { region, f } => (Route::Region(*region), f.clone()),
            Kind::IndexField { index, data, f } => (Route::Index { index: *index, data: *data }, f.clone()),
            Kind::BankField { region, bank, bank_val, f } => (Route::Bank { region: *region, bank: *bank, val: *bank_val }, f.clone()),
            _ => return None,
        })
    }

    /// Value of a field: an integer if it fits, else a buffer.
    pub(crate) fn field_read(&mut self, id: NodeId) -> Res<Val> {
        if let Some(Kind::BufField { buf, bit_off, bit_len }) = self.kind(id) {
            let b = buf.borrow();
            let (off, len) = (*bit_off, *bit_len);
            if off.saturating_add(len as u64) > b.len() as u64 * 8 {
                return Err(Error::Malformed("buffer field beyond its buffer"));
            }
            return Ok(if len <= if self.int32 { 32 } else { 64 } {
                Val::Int(get_bits(&b, off, len))
            } else {
                let mut out = alloc::vec![0u8; (len as usize).div_ceil(8)];
                for i in 0..len as u64 {
                    set_bits(&mut out, i, 1, get_bits(&b, off + i, 1));
                }
                Val::buf(out)
            });
        }
        let (route, fi) = self.field_desc(id).ok_or(Error::Type("not a field"))?;
        if let Route::Region(r) = route {
            if let Some(sp) = self.special_space(r) {
                return self.special_field(r, sp, &fi, None);
            }
        }
        let len = fi.bit_len;
        self.alloc((len as usize).div_ceil(8))?;
        let mut out = alloc::vec![0u8; (len as usize).div_ceil(8)];
        self.field_rw(&route, &fi, &mut out, false)?;
        Ok(if len <= if self.int32 { 32 } else { 64 } { Val::Int(get_bits(&out, 0, len)) } else { Val::buf(out) })
    }

    pub(crate) fn field_write(&mut self, id: NodeId, v: Val) -> Res<()> {
        if let Some(Kind::BufField { buf, bit_off, bit_len }) = self.kind(id) {
            let (buf, off, len) = (buf.clone(), *bit_off, *bit_len);
            let src = self.val_bytes(&v)?;
            let mut b = buf.borrow_mut();
            if off.saturating_add(len as u64) > b.len() as u64 * 8 {
                return Err(Error::Malformed("buffer field beyond its buffer"));
            }
            for i in 0..len as u64 {
                set_bits(&mut b, off + i, 1, get_bits(&src, i, 1));
            }
            return Ok(());
        }
        let (route, fi) = self.field_desc(id).ok_or(Error::Type("not a field"))?;
        if let Route::Region(r) = route {
            if let Some(sp) = self.special_space(r) {
                let v = self.resolve(v)?;
                let out = self.special_field(r, sp, &fi, Some(&v))?;
                // The transfer buffer is bidirectional: the caller sees status and returned data.
                if let (Val::Buf(dst), Val::Buf(src)) = (&v, &out) {
                    let src = src.borrow();
                    let mut dst = dst.borrow_mut();
                    let n = src.len().min(dst.len());
                    dst[..n].copy_from_slice(&src[..n]);
                }
                return Ok(());
            }
        }
        let mut data = self.val_bytes(&v)?;
        data.resize((fi.bit_len as usize).div_ceil(8).max(data.len().min(1 << 20)), 0);
        self.field_rw(&route, &fi, &mut data, true)
    }

    /// Address spaces whose fields are transactions, not bit ranges.
    fn special_space(&self, r: NodeId) -> Option<u8> {
        match self.kind(r) {
            Some(Kind::Region { space, .. }) if matches!(*space, space::SMBUS | space::SERIAL | space::GPIO) => Some(*space),
            _ => None,
        }
    }

    /// Canonical path of the namespace object a `ResourceSource` string names.
    fn source_path(&self, from: NodeId, src: &str) -> Option<String> {
        let mut scope = self.parent_of(from);
        for _ in 0..8 {
            if let Some(n) = self.find(scope, src) {
                return Some(self.path_of(n));
            }
            if src.starts_with('\\') || scope == ROOT {
                break;
            }
            scope = self.parent_of(scope);
        }
        None
    }

    /// A field of an SMBus, GenericSerialBus or GeneralPurposeIO region (Linux: acpi_ex_{read,write}_
    /// {serial_bus,gpio}).  Every length is validated here; the host does the transaction.
    fn special_field(&mut self, r: NodeId, sp: u8, fi: &FieldInfo, write: Option<&Val>) -> Res<Val> {
        if sp == space::GPIO {
            let conn = fi.conn.clone().ok_or(Error::Malformed("GPIO field without a Connection"))?;
            let res = resource::parse(&conn);
            let Some(resource::Resource::Gpio { interrupt, pins, source, .. }) = res.into_iter().next() else {
                return Err(Error::Malformed("GPIO Connection is not a GPIO descriptor"));
            };
            let (idx, n) = (fi.bit_off.saturating_sub(fi.conn_base) as usize, fi.bit_len as usize);
            if n == 0 || n > 64 || idx >= pins.len() || idx + n > pins.len() {
                return Err(Error::Host(format!("GPIO field of {n} pin(s) at index {idx} beyond the {} pin(s) of its connection", pins.len())));
            }
            let src = self.source_path(r, &source).ok_or_else(|| Error::NotFound(source.clone()))?;
            let val = match write {
                Some(v) => {
                    let b = self.val_bytes(v)?;
                    Some(b.iter().take(8).enumerate().fold(0u64, |a, (i, x)| a | (*x as u64) << (8 * i)))
                }
                None => None,
            };
            let got = self.host.gpio_access(&src, &pins[idx..idx + n], interrupt, val).ok_or_else(|| Error::Host(format!("GPIO access on {src} refused")))?;
            return Ok(Val::Int(if n < 64 { got & ((1u64 << n) - 1) } else { got }));
        }
        // SMBus / GenericSerialBus: buffer = status, length, data...
        let attrib = fi.attrib;
        let dlen: usize = match attrib {
            0x02 => 0,
            0x04 | 0x06 => 1,
            0x08 | 0x0c => 2,
            0x0a | 0x0b | 0x0d | 0x0e | 0x0f => {
                if sp == space::SMBUS { 32 } else { 255 }
            }
            _ => return Err(Error::Host(format!("invalid serial bus protocol {attrib:#x}"))),
        };
        if sp == space::SERIAL && attrib == 0x0f && write.is_none() {
            return Err(Error::Host("direct read with a write-then-read protocol".into()));
        }
        let total = 2 + dlen;
        self.alloc(total)?;
        let mut buf = alloc::vec![0u8; total];
        if let Some(v) = write {
            let src = self.val_bytes(v)?;
            if !matches!(self.resolve(v.clone())?, Val::Buf(_)) {
                return Err(Error::Type("serial bus write needs a buffer"));
            }
            let n = src.len().min(total);
            buf[..n].copy_from_slice(&src[..n]);
        }
        let (controller, addr, ten_bit, command) = if sp == space::SERIAL {
            let conn = fi.conn.clone().ok_or(Error::Malformed("serial bus field without a Connection"))?;
            let res = resource::parse(&conn);
            let Some(resource::Resource::I2c { addr, ten_bit, source, .. }) = res.into_iter().next() else {
                return Err(Error::Host("Connection is not an I2C descriptor (only I2C is supported)".into()));
            };
            let path = self.source_path(r, &source).ok_or_else(|| Error::NotFound(source.clone()))?;
            // The command is the field's byte offset in the region.
            (path, addr, ten_bit, fi.bit_off / 8)
        } else {
            (self.path_of(self.parent_of(r)), 0, false, fi.bit_off / 8)
        };
        let req = SerialReq { space: sp, write: write.is_some(), attrib, acc_len: fi.acc_len, command, controller: controller.clone(), addr, ten_bit };
        if self.debug > 1 {
            let m = format!("acpi-aml: serial sp{sp} on {controller} addr {addr:#x} attrib {attrib:#x} cmd {command:#x} {}", if write.is_some() { "write" } else { "read" });
            self.host.log(&m);
        }
        self.host.serial_xfer(&req, &mut buf).ok_or_else(|| Error::Host(format!("serial bus access refused (no controller {controller}, or protocol {attrib:#x} unsupported)")))?;
        Ok(Val::buf(buf))
    }

    fn val_bytes(&mut self, v: &Val) -> Res<Vec<u8>> {
        let v = self.resolve(v.clone())?;
        Ok(match &v {
            Val::Int(i) => i.to_le_bytes().to_vec(),
            Val::Buf(b) => b.borrow().clone(),
            Val::Str(s) => s.to_vec(),
            _ => return Err(Error::Type("cannot store this type into a field")),
        })
    }

    /// Access width in bits for a field.
    fn access_bits(&self, route: &Route, fi: &FieldInfo) -> u32 {
        match fi.flags & 0xf {
            2 => 16,
            3 => 32,
            4 => 64,
            1 | 5 => 8,
            _ => {
                // AnyAcc: byte, except system memory where the narrowest aligned unit that
                // holds the whole field avoids splitting registers into byte accesses.
                let mem = match route {
                    Route::Region(r) | Route::Bank { region: r, .. } => matches!(self.kind(*r), Some(Kind::Region { space: 0, .. })),
                    Route::Index { .. } => false,
                };
                if !mem {
                    return 8;
                }
                let mut w = 8u32;
                while w < 64 && (fi.bit_off % w as u64) + fi.bit_len as u64 > w as u64 {
                    w *= 2;
                }
                w
            }
        }
    }

    fn field_rw(&mut self, route: &Route, fi: &FieldInfo, buf: &mut [u8], write: bool) -> Res<()> {
        if fi.bit_len == 0 {
            return Ok(());
        }
        let w = self.access_bits(route, fi) as u64;
        let start = fi.bit_off;
        let end = start.checked_add(fi.bit_len as u64).ok_or(Error::Malformed("field overflow"))?;
        let first = start / w;
        let last = (end - 1) / w;
        if last - first > 4096 {
            return Err(Error::Budget("field too wide"));
        }
        let update = (fi.flags >> 5) & 3;
        for u in first..=last {
            self.step()?;
            let ustart = u * w;
            let lo = start.max(ustart) - ustart;
            let hi = end.min(ustart + w) - ustart;
            let nb = (hi - lo) as u32;
            let fpos = start.max(ustart) - start;
            let byte_off = u * w / 8;
            if !write {
                let v = self.unit_io(route, byte_off, w as u8, None)?;
                set_bits(buf, fpos, nb, v >> lo);
            } else {
                let part = get_bits(buf, fpos, nb);
                let full = nb as u64 == w;
                let base = if full {
                    0
                } else {
                    match update {
                        0 => self.unit_io(route, byte_off, w as u8, None)?,
                        1 => u64::MAX,
                        _ => 0,
                    }
                };
                let m = if nb >= 64 { u64::MAX } else { ((1u64 << nb) - 1) << lo };
                let v = (base & !m) | ((part << lo) & m);
                let v = if w < 64 { v & ((1u64 << w) - 1) } else { v };
                self.unit_io(route, byte_off, w as u8, Some(v))?;
            }
        }
        Ok(())
    }

    fn unit_io(&mut self, route: &Route, byte_off: u64, bits: u8, write: Option<u64>) -> Res<u64> {
        match route {
            Route::Region(r) => self.region_rw(*r, byte_off, bits, write),
            Route::Bank { region, bank, val } => {
                self.field_write(*bank, Val::Int(*val))?;
                self.region_rw(*region, byte_off, bits, write)
            }
            Route::Index { index, data } => {
                self.field_write(*index, Val::Int(byte_off))?;
                match write {
                    None => {
                        let v = self.field_read(*data)?;
                        self.to_int(v)
                    }
                    Some(v) => {
                        self.field_write(*data, Val::Int(v))?;
                        Ok(0)
                    }
                }
            }
        }
    }

    /// One access of `bits` at `byte_off` inside operation region `r`.
    fn region_rw(&mut self, r: NodeId, byte_off: u64, bits: u8, write: Option<u64>) -> Res<u64> {
        let (sp, base, len, pci) = match self.kind(r) {
            Some(Kind::Region { space, base, len, pci }) => (*space, *base, *len, *pci),
            _ => return Err(Error::Type("field of a non-region")),
        };
        let nbytes = bits as u64 / 8;
        if byte_off.checked_add(nbytes).is_none_or(|e| e > len) {
            return Err(Error::Host(format!("access at {byte_off:#x} beyond region of {len:#x} bytes")));
        }
        let addr = base.checked_add(byte_off).ok_or(Error::Malformed("region address overflow"))?;
        if self.debug > 1 {
            let m = format!("acpi-aml: region sp{sp} {addr:#x} {bits}b {}", match write { Some(v) => format!("<- {v:#x}"), None => "read".into() });
            self.host.log(&m);
        }
        match sp {
            space::PCI_CONFIG => {
                let (seg, bus, dev, func) = match pci {
                    Some(p) => p,
                    None => {
                        let p = self.pci_id(r)?;
                        if let Some(Kind::Region { pci, .. }) = self.nodes.get_mut(r as usize).map(|n| &mut n.kind) {
                            *pci = Some(p);
                        }
                        p
                    }
                };
                let off = addr as u16;
                match write {
                    None => self.host.pci_read(seg, bus, dev, func, off, bits).ok_or_else(|| Error::Host("PCI config read".into())),
                    Some(v) => {
                        if self.host.pci_write(seg, bus, dev, func, off, bits, v) { Ok(0) } else { Err(Error::Host("PCI config write".into())) }
                    }
                }
            }
            space::MEMORY | space::IO | space::EC | space::CMOS => {
                // The embedded controller is byte oriented: wider accesses become byte runs.
                if sp == space::EC && bits > 8 {
                    let mut v = 0u64;
                    for i in 0..nbytes {
                        match write {
                            None => {
                                let b = self.host.region_read(sp, addr + i, 8).ok_or_else(|| Error::Host("EC read".into()))?;
                                v |= (b & 0xff) << (8 * i);
                            }
                            Some(x) => {
                                if !self.host.region_write(sp, addr + i, 8, (x >> (8 * i)) & 0xff) {
                                    return Err(Error::Host("EC write".into()));
                                }
                            }
                        }
                    }
                    return Ok(v);
                }
                match write {
                    None => self.host.region_read(sp, addr, bits).ok_or_else(|| Error::Host(format!("read of space {sp} at {addr:#x} refused"))),
                    Some(v) => {
                        if self.host.region_write(sp, addr, bits, v) {
                            Ok(0)
                        } else {
                            Err(Error::Host(format!("write of space {sp} at {addr:#x} refused")))
                        }
                    }
                }
            }
            other => Err(Error::Unsupported(format!("operation region space {other}"))),
        }
    }

    /// Segment/bus/device/function of the PCI device (or host bridge) a PCI_Config region belongs to.
    fn pci_id(&mut self, region: NodeId) -> Res<(u16, u8, u8, u8)> {
        // Walk up to the nearest device with an _ADR; remember the chain up to the root bridge.
        let mut chain: Vec<NodeId> = Vec::new();
        let mut cur = self.parent_of(region);
        let mut guard = 0;
        let mut root_bridge = None;
        while cur != ROOT && guard < 32 {
            guard += 1;
            if self.is_device(cur) {
                let hid = self.id_string(cur, "_HID");
                let cid = self.id_string(cur, "_CID");
                let is_root = |s: &Option<String>| matches!(s.as_deref(), Some("PNP0A03" | "PNP0A08"));
                if is_root(&hid) || is_root(&cid) {
                    root_bridge = Some(cur);
                    break;
                }
                if self.child(cur, "_ADR").is_some() {
                    chain.push(cur);
                }
            }
            cur = self.parent_of(cur);
        }
        let root = root_bridge.ok_or_else(|| Error::Host("PCI_Config region outside a PCI host bridge".into()))?;
        let seg = self.eval_int(root, "_SEG").unwrap_or(0) as u16;
        let mut bus = self.eval_int(root, "_BBN").unwrap_or(0) as u8;
        chain.reverse();
        if chain.is_empty() {
            // A region directly in the host bridge: device 0 function 0 (the bridge itself).
            return Ok((seg, bus, 0, 0));
        }
        let n = chain.len();
        for (i, dev) in chain.iter().enumerate() {
            let adr = self.eval_int(*dev, "_ADR").ok_or_else(|| Error::Host("PCI device without _ADR".into()))?;
            let (d, f) = (((adr >> 16) & 0x1f) as u8, (adr & 7) as u8);
            if i + 1 == n {
                return Ok((seg, bus, d, f));
            }
            // A bridge on the way: its secondary bus number leads on.
            bus = self.host.pci_read(seg, bus, d, f, 0x19, 8).ok_or_else(|| Error::Host("PCI bridge read".into()))? as u8;
        }
        Err(Error::Malformed("PCI path"))
    }
}
