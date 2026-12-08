// SPDX-License-Identifier: GPL-2.0-only
//! Interrupt controller: source -> CPU line routing (interrupt matrix) plus CPU-side enable/priority/threshold/type.
//! C3: both live in the INTERRUPT_CORE0 block.  C5/C6: INTMTX for mapping and PLIC_MX for the CPU side.
//! P4 (CLIC) is not supported: `IntCtl::new` fails with `Unsupported`.
//! CPU lines 1..=31 are usable (line 0 is not).  Priorities 1..=15; threshold 0..=15 masks lines whose priority <= it.
use crate::{Chip, Error, Mmio};
use esp_regs::regs::intc::{Layout, layout};

pub const MAX_LINE: u32 = 31;
pub const MAX_PRIO: u32 = 15;

pub struct IntCtl<M: Mmio> {
    m: M,
    mtx: usize,
    cpu: usize,
    lay: Layout,
}

impl<M: Mmio> IntCtl<M> {
    pub fn new(m: M, chip: Chip, mtx_base: usize, cpu_base: usize) -> Result<Self, Error> {
        let lay = layout(chip).ok_or(Error::Unsupported)?;
        Ok(IntCtl { m, mtx: mtx_base, cpu: cpu_base, lay })
    }
    fn mtx_w(&self, o: u32, v: u32) {
        self.m.write32(self.mtx + o as usize, v)
    }
    fn cpu_r(&self, o: u32) -> u32 {
        self.m.read32(self.cpu + o as usize)
    }
    fn cpu_w(&self, o: u32, v: u32) {
        self.m.write32(self.cpu + o as usize, v)
    }
    fn chk_line(line: u32) -> Result<(), Error> {
        if (1..=MAX_LINE).contains(&line) { Ok(()) } else { Err(Error::InvalidArg) }
    }
    /// Connect peripheral `source` to CPU `line`.
    pub fn route(&mut self, source: u32, line: u32) -> Result<(), Error> {
        Self::chk_line(line)?;
        if source >= self.lay.n_sources {
            return Err(Error::InvalidArg);
        }
        self.mtx_w(self.lay.map_off + 4 * source, line);
        Ok(())
    }
    pub fn mapped_line(&self, source: u32) -> Result<u32, Error> {
        if source >= self.lay.n_sources {
            return Err(Error::InvalidArg);
        }
        Ok(self.m.read32(self.mtx + (self.lay.map_off + 4 * source) as usize) & 0x1F)
    }
    pub fn enable_line(&mut self, line: u32) -> Result<(), Error> {
        Self::chk_line(line)?;
        let v = self.cpu_r(self.lay.enable);
        self.cpu_w(self.lay.enable, v | (1 << line));
        Ok(())
    }
    pub fn disable_line(&mut self, line: u32) -> Result<(), Error> {
        Self::chk_line(line)?;
        let v = self.cpu_r(self.lay.enable);
        self.cpu_w(self.lay.enable, v & !(1 << line));
        Ok(())
    }
    pub fn set_priority(&mut self, line: u32, prio: u32) -> Result<(), Error> {
        Self::chk_line(line)?;
        if !(1..=MAX_PRIO).contains(&prio) {
            return Err(Error::InvalidArg);
        }
        self.cpu_w(self.lay.pri0 + 4 * line, prio);
        Ok(())
    }
    pub fn set_threshold(&mut self, thr: u32) -> Result<(), Error> {
        if thr > MAX_PRIO {
            return Err(Error::InvalidArg);
        }
        self.cpu_w(self.lay.thresh, thr);
        Ok(())
    }
    /// Edge (`true`) or level (`false`) triggered CPU line.
    pub fn set_edge(&mut self, line: u32, edge: bool) -> Result<(), Error> {
        Self::chk_line(line)?;
        let v = self.cpu_r(self.lay.type_);
        self.cpu_w(self.lay.type_, if edge { v | (1 << line) } else { v & !(1 << line) });
        Ok(())
    }
    /// Acknowledge an edge-triggered line (pulse the clear register).
    pub fn clear_edge(&mut self, line: u32) -> Result<(), Error> {
        Self::chk_line(line)?;
        self.cpu_w(self.lay.clear, 1 << line);
        self.cpu_w(self.lay.clear, 0);
        Ok(())
    }
    /// Bitmap of pending CPU lines.
    pub fn pending(&self) -> u32 {
        self.cpu_r(self.lay.eip_status)
    }
    /// Convenience: route + priority + level + enable.
    pub fn setup(&mut self, source: u32, line: u32, prio: u32, edge: bool) -> Result<(), Error> {
        Self::chk_line(line)?;
        if source >= self.lay.n_sources || !(1..=MAX_PRIO).contains(&prio) {
            return Err(Error::InvalidArg);
        }
        self.set_priority(line, prio)?;
        self.set_edge(line, edge)?;
        self.route(source, line)?;
        self.enable_line(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp_regs::mock::MockMmio;
    use esp_regs::regs::intc::c3_src;
    const B: usize = 0x600C_2000;

    #[test]
    fn c3_offsets_and_setup() {
        let m = MockMmio::new();
        let mut ic = IntCtl::new(&m, Chip::C3, B, B).unwrap();
        ic.setup(c3_src::UART0, 5, 3, false).unwrap();
        assert_eq!(m.peek(B + 4 * 21), 5);
        assert_eq!(m.peek(B + 0x104), 1 << 5);
        assert_eq!(m.peek(B + 0x114 + 20), 3);
        assert_eq!(m.peek(B + 0x108), 0);
        ic.setup(c3_src::SYSTIMER_T0, 6, 7, true).unwrap();
        assert_eq!(m.peek(B + 0x108), 1 << 6);
        assert_eq!(m.peek(B + 0x104), (1 << 5) | (1 << 6));
        assert_eq!(ic.mapped_line(c3_src::SYSTIMER_T0), Ok(6));
        ic.disable_line(5).unwrap();
        assert_eq!(m.peek(B + 0x104), 1 << 6);
        ic.set_threshold(2).unwrap();
        assert_eq!(m.peek(B + 0x194), 2);
        ic.clear_edge(6).unwrap();
        assert_eq!(m.writes_to(B + 0x10C), vec![1 << 6, 0]);
        m.poke(B + 0x110, 0x40);
        assert_eq!(ic.pending(), 0x40);
    }

    #[test]
    fn c6_uses_plic_layout() {
        let m = MockMmio::new();
        let mut ic = IntCtl::new(&m, Chip::C6, 0x6001_0000, 0x2000_1000).unwrap();
        ic.setup(10, 3, 5, false).unwrap();
        assert_eq!(m.peek(0x6001_0000 + 40), 3);
        assert_eq!(m.peek(0x2000_1000), 1 << 3);
        assert_eq!(m.peek(0x2000_1000 + 0x10 + 12), 5);
        ic.set_threshold(1).unwrap();
        assert_eq!(m.peek(0x2000_1000 + 0x90), 1);
    }

    #[test]
    fn p4_unsupported_and_ranges_checked() {
        let m = MockMmio::new();
        assert!(matches!(IntCtl::new(&m, Chip::P4, 0, 0), Err(Error::Unsupported)));
        let mut ic = IntCtl::new(&m, Chip::C3, B, B).unwrap();
        assert_eq!(ic.route(62, 1), Err(Error::InvalidArg));
        assert_eq!(ic.route(0, 0), Err(Error::InvalidArg));
        assert_eq!(ic.route(0, 32), Err(Error::InvalidArg));
        assert_eq!(ic.enable_line(0), Err(Error::InvalidArg));
        assert_eq!(ic.set_priority(1, 0), Err(Error::InvalidArg));
        assert_eq!(ic.set_priority(1, 16), Err(Error::InvalidArg));
        assert_eq!(ic.set_threshold(16), Err(Error::InvalidArg));
        assert_eq!(ic.mapped_line(100), Err(Error::InvalidArg));
        assert!(m.log().is_empty(), "rejected calls must not touch hardware");
    }
}
