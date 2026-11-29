// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel PCH pin controllers ("pinctrl communities"), as the GPIO side of
//! drivers/pinctrl/intel/pinctrl-intel.c.  UNTESTED ON REAL HARDWARE: verified only against the
//! software register model in selftest.rs.
//!
//! Two platform generations are ported completely (pad group tables from pinctrl-tigerlake.c and
//! pinctrl-cannonlake.c):
//!   * Tiger Lake-LP: ACPI `INT34C5`, `INTC1055` (4 communities, 277 pads)
//!   * Cannon Lake-LP: ACPI `INT34BB` (3 communities, 244 pads)
//! Any other Intel pinctrl HID logs `gpio-intel: unsupported platform <HID>` and is left alone.
//!
//! `_CRS` carries one memory resource per community, in community order.  Each community has
//! REVID (features), PADBAR (offset of the pad configuration registers), PAD_OWN (who owns a
//! pad), HOSTSW_OWN (ACPI or host mode), GPI_IS/GPI_IE (interrupt status/enable per pad group)
//! and per pad PADCFG0 (mode, direction, rx/tx state, interrupt type) and PADCFG1 (pulls).

use super::*;

const REVID: u32 = 0x000;
const PADBAR: u32 = 0x00c;
const PAD_OWN: u32 = 0x020;
const HOSTSW_OWN: u32 = 0x0b0;
const GPI_IS: u32 = 0x100;
const GPI_IE: u32 = 0x120;

const PADCFG0_RXEVCFG_MASK: u32 = 3 << 25;
const RXEV_LEVEL: u32 = 0 << 25;
const RXEV_EDGE: u32 = 1 << 25;
const RXEV_DISABLED: u32 = 2 << 25;
const RXEV_BOTH: u32 = 3 << 25;
const PADCFG0_RXINV: u32 = 1 << 23;
const PADCFG0_ROUTING: u32 = (1 << 20) | (1 << 19) | (1 << 18) | (1 << 17);
const PADCFG0_PMODE_MASK: u32 = 0xf << 10;
const PADCFG0_RXDIS: u32 = 1 << 9;
const PADCFG0_TXDIS: u32 = 1 << 8;
const PADCFG0_RXSTATE: u32 = 1 << 1;
const PADCFG0_TXSTATE: u32 = 1 << 0;
const PADCFG1_TERM_UP: u32 = 1 << 13;
const PADCFG1_TERM_MASK: u32 = 7 << 10;
const PADCFG1_TERM_20K: u32 = 4 << 10;

const NOMAP: i32 = -1;

/// One community: pin range and its pad groups (first pin, last pin, GPIO base or `NOMAP`).
pub struct Spec {
    pin_base: u32,
    npins: u32,
    gpps: &'static [(u32, u32, i32)],
}

pub struct Platform {
    name: &'static str,
    comms: &'static [Spec],
}

static TGL_LP: Platform = Platform {
    name: "Tiger Lake-LP",
    comms: &[
        Spec { pin_base: 0, npins: 67, gpps: &[(0, 25, 0), (26, 41, 32), (42, 66, 64)] },
        Spec { pin_base: 67, npins: 104, gpps: &[(67, 74, 96), (75, 98, 128), (99, 119, 160), (120, 143, 192), (144, 170, 224)] },
        Spec { pin_base: 171, npins: 89, gpps: &[(171, 194, 256), (195, 219, 288), (220, 225, NOMAP), (226, 250, 320), (251, 259, NOMAP)] },
        Spec { pin_base: 260, npins: 17, gpps: &[(260, 267, 352), (268, 276, NOMAP)] },
    ],
};

static CNL_LP: Platform = Platform {
    name: "Cannon Lake-LP",
    comms: &[
        Spec { pin_base: 0, npins: 68, gpps: &[(0, 24, 0), (25, 50, 32), (51, 58, 64), (59, 67, NOMAP)] },
        Spec { pin_base: 68, npins: 113, gpps: &[(68, 92, 96), (93, 116, 128), (117, 140, 160), (141, 172, 192), (173, 180, 224)] },
        Spec { pin_base: 181, npins: 63, gpps: &[(181, 204, 256), (205, 228, 288), (229, 237, NOMAP), (238, 243, NOMAP)] },
    ],
};

fn platform(hid: &str) -> Option<&'static Platform> {
    match hid {
        "INT34C5" | "INTC1055" => Some(&TGL_LP),
        "INT34BB" => Some(&CNL_LP),
        _ => None,
    }
}

/// Other Intel pinctrl ids Linux knows (not ported here).
const OTHER_HIDS: &[&str] = &[
    "INT33B2", "INT33C7", "INT33FC", "INT33FF", "INT3437", "INT344B", "INT3450", "INT3451", "INT3452", "INT3453", "INT3455", "INT345D", "INT34C3", "INT34C4", "INT34C6", "INT34C8", "INT34D1", "INT3536",
    "INTC1002", "INTC1003", "INTC1020", "INTC1056", "INTC1057", "INTC105E", "INTC1071", "INTC1082", "INTC1083", "INTC1084", "INTC1085", "INTC3000", "INTC3001",
];

pub fn is_intel_hid(hid: &str) -> bool {
    platform(hid).is_some() || OTHER_HIDS.contains(&hid)
}

struct Gpp {
    reg_num: u32,
    base: u32,
    size: u32,
    padown_num: u32,
}

struct Community {
    regs: Arc<dyn Regs>,
    pin_base: u32,
    npins: u32,
    gpps: Vec<Gpp>,
    pad_off: u32,
    nregs: u32,
    three_bit_pad_own: bool,
}

pub struct IntelGpio {
    comms: Vec<Community>,
    /// GPIO offset -> (community, pin), `None` for holes.
    map: Vec<Option<(u8, u32)>>,
    label: String,
    parent: String,
    lock: Spinlock<()>,
}

impl IntelGpio {
    /// `regs`: one register file per community with its length in bytes, in `_CRS` order.
    pub fn new(plat: &Platform, regs: Vec<(Arc<dyn Regs>, u32)>, label: &str, parent: &str) -> Result<IntelGpio, Errno> {
        if regs.len() < plat.comms.len() {
            return Err(EINVAL);
        }
        let mut comms = Vec::new();
        let mut map: Vec<Option<(u8, u32)>> = Vec::new();
        for (ci, (spec, (r, len))) in plat.comms.iter().zip(regs.into_iter()).enumerate() {
            let rev = r.read(REVID);
            if rev == !0 {
                return Err(ENODEV); // not present
            }
            let revision = rev >> 16;
            let nregs = if revision >= 0x092 { 4 } else { 2 };
            let pad_off = r.read(PADBAR);
            let end = pad_off as u64 + spec.npins as u64 * nregs as u64 * 4;
            if pad_off % 4 != 0 || end > len as u64 {
                println!("gpio-intel: community {ci}: PADBAR {pad_off:#x} does not fit the {len:#x} byte register block");
                return Err(EINVAL);
            }
            let mut gpps = Vec::new();
            let mut padown_num = 0;
            for (gi, &(first, last, gbase)) in spec.gpps.iter().enumerate() {
                let size = last - first + 1;
                if size > 32 || first < spec.pin_base || last >= spec.pin_base + spec.npins {
                    return Err(EINVAL);
                }
                let g = Gpp { reg_num: gi as u32, base: first, size, padown_num };
                padown_num += (size * 4).div_ceil(32);
                // The registers this group needs must exist.
                let need = [PAD_OWN + (g.padown_num + size.div_ceil(8)) * 4, GPI_IS + (gi as u32 + 1) * 4, GPI_IE + (gi as u32 + 1) * 4, HOSTSW_OWN + (gi as u32 + 1) * 4];
                if need.iter().any(|&n| n > len) {
                    return Err(EINVAL);
                }
                if gbase != NOMAP {
                    let gb = gbase as usize;
                    if map.len() < gb + size as usize {
                        map.resize(gb + size as usize, None);
                    }
                    for k in 0..size {
                        map[gb + k as usize] = Some((ci as u8, first + k));
                    }
                }
                gpps.push(g);
            }
            comms.push(Community { regs: r, pin_base: spec.pin_base, npins: spec.npins, gpps, pad_off, nregs, three_bit_pad_own: revision >= 0x110 });
        }
        Ok(IntelGpio { comms, map, label: label.into(), parent: parent.into(), lock: Spinlock::new(()) })
    }

    /// Where a GPIO offset lives: (community, pad group, pin, pad number inside the community).
    fn loc(&self, off: u32) -> Option<(&Community, &Gpp, u32, u32)> {
        let (ci, pin) = (*self.map.get(off as usize)?)?;
        let c = self.comms.get(ci as usize)?;
        let g = c.gpps.iter().find(|g| pin >= g.base && pin < g.base + g.size)?;
        Some((c, g, pin, pin - c.pin_base))
    }

    fn cfg(c: &Community, padno: u32, reg: u32) -> u32 {
        c.pad_off + padno * c.nregs * 4 + reg
    }

    fn owned_by_host(&self, c: &Community, g: &Gpp, pin: u32, padno: u32) -> bool {
        if c.three_bit_pad_own {
            return c.regs.read(PAD_OWN + padno * 4) & 7 == 0;
        }
        let gpp_off = pin - g.base;
        let v = c.regs.read(PAD_OWN + g.padown_num * 4 + (gpp_off / 8) * 4);
        v & (0xf << ((gpp_off % 8) * 4)) == 0
    }

    /// HOSTSW_OWN bit clear = the pad belongs to ACPI (no GPI_IS updates).
    fn acpi_mode(&self, c: &Community, g: &Gpp, pin: u32) -> bool {
        c.regs.read(HOSTSW_OWN + g.reg_num * 4) & (1 << (pin - g.base)) == 0
    }

    fn rmw(&self, off: u32, reg: u32, clear: u32, set: u32) -> Result<(), Errno> {
        let (c, _, _, padno) = self.loc(off).ok_or(EINVAL)?;
        let a = Self::cfg(c, padno, reg);
        let _g = self.lock.lock();
        let v = c.regs.read(a);
        c.regs.write(a, (v & !clear) | set);
        Ok(())
    }

    fn rd(&self, off: u32, reg: u32) -> Result<u32, Errno> {
        let (c, _, _, padno) = self.loc(off).ok_or(EINVAL)?;
        Ok(c.regs.read(Self::cfg(c, padno, reg)))
    }

    /// Both rx and tx connected (GPIODIS = 0) or tx only count as "output" like Linux.
    fn connects_output(v: u32) -> bool {
        v & PADCFG0_TXDIS == 0
    }

    fn gpi(&self, off: u32, base: u32) -> Option<(Arc<dyn Regs>, u32, u32)> {
        let (c, g, pin, _) = self.loc(off)?;
        Some((c.regs.clone(), base + g.reg_num * 4, 1 << (pin - g.base)))
    }
}

impl Chip for IntelGpio {
    fn label(&self) -> String {
        self.label.clone()
    }
    fn ngpio(&self) -> u32 {
        self.map.len() as u32
    }
    fn parent_path(&self) -> String {
        self.parent.clone()
    }
    fn usable(&self, off: u32) -> bool {
        match self.loc(off) {
            Some((c, g, pin, padno)) => self.owned_by_host(c, g, pin, padno),
            None => false,
        }
    }
    fn claim(&self, off: u32) -> Result<(), Errno> {
        // A pad in another mode becomes a GPIO input with the interrupt routing off; a pad that
        // is already a GPIO keeps the firmware's settings (no glitch).
        let v = self.rd(off, 0)?;
        if v & PADCFG0_PMODE_MASK != 0 {
            self.rmw(off, 0, PADCFG0_PMODE_MASK | PADCFG0_ROUTING | PADCFG0_RXDIS, PADCFG0_TXDIS)?;
        }
        Ok(())
    }
    fn is_out(&self, off: u32) -> Result<bool, Errno> {
        let v = self.rd(off, 0)?;
        Ok(v & PADCFG0_PMODE_MASK == 0 && Self::connects_output(v))
    }
    fn dir_in(&self, off: u32) -> Result<(), Errno> {
        self.rmw(off, 0, PADCFG0_RXDIS, PADCFG0_TXDIS)
    }
    fn dir_out(&self, off: u32, v: bool) -> Result<(), Errno> {
        self.set(off, v)?;
        self.rmw(off, 0, PADCFG0_TXDIS, PADCFG0_RXDIS)
    }
    fn get(&self, off: u32) -> Result<bool, Errno> {
        let v = self.rd(off, 0)?;
        Ok(v & if Self::connects_output(v) { PADCFG0_TXSTATE } else { PADCFG0_RXSTATE } != 0)
    }
    fn set(&self, off: u32, v: bool) -> Result<(), Errno> {
        self.rmw(off, 0, PADCFG0_TXSTATE, if v { PADCFG0_TXSTATE } else { 0 })
    }
    fn set_bias(&self, off: u32, b: Bias) -> Result<(), Errno> {
        match b {
            Bias::AsIs => Ok(()),
            Bias::Disabled => self.rmw(off, 4, PADCFG1_TERM_MASK | PADCFG1_TERM_UP, 0),
            Bias::PullUp => self.rmw(off, 4, PADCFG1_TERM_MASK | PADCFG1_TERM_UP, PADCFG1_TERM_20K | PADCFG1_TERM_UP),
            Bias::PullDown => self.rmw(off, 4, PADCFG1_TERM_MASK | PADCFG1_TERM_UP, PADCFG1_TERM_20K),
        }
    }
    fn irq_set(&self, off: u32, t: Trig) -> Result<(), Errno> {
        let (c, g, pin, _) = self.loc(off).ok_or(EINVAL)?;
        let (is, ie) = (self.gpi(off, GPI_IS).ok_or(EINVAL)?, self.gpi(off, GPI_IE).ok_or(EINVAL)?);
        if t == Trig::None {
            let _g = self.lock.lock();
            let v = ie.0.read(ie.1) & !ie.2;
            ie.0.write(ie.1, v);
            is.0.write(is.1, is.2);
            return Ok(());
        }
        // Linux: a pad in ACPI mode cannot raise status bits.
        if self.acpi_mode(c, g, pin) {
            return Err(EPERM);
        }
        let (rx, inv) = match t {
            Trig::Both => (RXEV_BOTH, 0),
            Trig::Rising => (RXEV_EDGE, 0),
            Trig::Falling => (RXEV_EDGE, PADCFG0_RXINV),
            Trig::High => (RXEV_LEVEL, 0),
            Trig::Low => (RXEV_LEVEL, PADCFG0_RXINV),
            Trig::None => (RXEV_DISABLED, 0),
        };
        // GPIO mode, input, routing off; then the event type; then clear stale status and enable.
        self.rmw(off, 0, PADCFG0_PMODE_MASK | PADCFG0_ROUTING | PADCFG0_RXDIS | PADCFG0_RXEVCFG_MASK | PADCFG0_RXINV, PADCFG0_TXDIS | rx | inv)?;
        let _g = self.lock.lock();
        is.0.write(is.1, is.2);
        let v = ie.0.read(ie.1) | ie.2;
        ie.0.write(ie.1, v);
        Ok(())
    }
    fn irq_status(&self, off: u32) -> bool {
        match (self.gpi(off, GPI_IS), self.gpi(off, GPI_IE)) {
            (Some(is), Some(ie)) => is.0.read(is.1) & ie.0.read(ie.1) & is.2 != 0,
            _ => false,
        }
    }
    fn irq_ack(&self, off: u32) {
        if let Some(is) = self.gpi(off, GPI_IS) {
            let _g = self.lock.lock();
            is.0.write(is.1, is.2); // write 1 to clear
        }
    }
}

/// Probe one ACPI device: `INT34C5` and friends.
pub fn probe(d: &crate::acpi::AcpiDevice) {
    let Some(plat) = platform(&d.hid) else {
        println!("gpio-intel: unsupported platform {} ({})", d.hid, d.path);
        return;
    };
    let mems: Vec<(u64, u64)> = d
        .resources
        .iter()
        .filter_map(|r| match r {
            crate::acpi::aml::resource::Resource::Mem { min, len, .. } if *len >= 0x100 => Some((*min, *len)),
            _ => None,
        })
        .collect();
    if mems.len() < plat.comms.len() {
        println!("gpio-intel: {} ({}): {} memory resource(s), {} {} communities need one each", d.path, d.hid, mems.len(), plat.comms.len(), plat.name);
        return;
    }
    let mut regs: Vec<(Arc<dyn Regs>, u32)> = Vec::new();
    for &(addr, len) in mems.iter().take(plat.comms.len()) {
        let map = len.min(0x10000);
        // Safety: ranges the firmware assigned to this device, the same trust as a PCI BAR.
        let Some(base) = (unsafe { crate::mm::paging::ioremap(addr, map) }) else {
            println!("gpio-intel: {}: cannot map {addr:#x}+{map:#x}", d.path);
            return;
        };
        regs.push((Arc::new(Mmio::new(base, map)), map as u32));
    }
    let label = alloc::format!("{}:{:02}", d.hid, d.uid.as_deref().and_then(|u| u.parse::<u32>().ok()).unwrap_or(0));
    match IntelGpio::new(plat, regs, &label, &d.devpath) {
        Ok(c) => {
            println!("gpio-intel: {} ({}): {} pin controller, {} lines (UNTESTED ON REAL HARDWARE)", d.path, d.hid, plat.name, c.ngpio());
            add_chip(Arc::new(c), Some((d.path.clone(), d.node)));
        }
        Err(e) => println!("gpio-intel: {} ({}): {} registers not usable (errno {})", d.path, d.hid, plat.name, e.0),
    }
}

/// Software-model entry point: the platform by ACPI id.
pub fn platform_for(hid: &str) -> Option<&'static Platform> {
    platform(hid)
}

pub fn new_for_model(plat: &Platform, regs: Vec<(Arc<dyn Regs>, u32)>) -> Result<IntelGpio, Errno> {
    IntelGpio::new(plat, regs, "model", "/devices/platform")
}

impl Platform {
    pub fn ncommunities(&self) -> usize {
        self.comms.len()
    }
}
