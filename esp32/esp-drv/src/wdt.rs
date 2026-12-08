// SPDX-License-Identifier: GPL-2.0-only
//! Watchdog handling.  After the ESP-IDF second-stage bootloader runs, MWDT0 and the RTC watchdog may still be armed
//! (the bootloader feeds them for its own purposes and the app is expected to take over).  A kernel that does not service
//! them resets within seconds, so [`Watchdogs::disable_all_at_boot`] is the first thing `_start` should call.
//!
//! Register access is guarded by a write-protect key: unlock, change, lock.  The sequence is checked against a mock that
//! enforces the protection; real behaviour is UNVERIFIED.
use crate::{Chip, Error, Mmio, Periph, Platform};
use esp_regs::regs::{rwdt, timg};

pub struct Watchdogs<M: Mmio> {
    m: M,
    chip: Chip,
    timg: [Option<usize>; 2],
    rwdt: Option<usize>,
}

fn timg_disable<M: Mmio>(m: &M, base: usize) -> Result<(), Error> {
    m.write32(base + timg::WDTWPROTECT as usize, timg::WDT_KEY);
    let c = m.read32(base + timg::WDTCONFIG0 as usize);
    m.write32(base + timg::WDTCONFIG0 as usize, c & !(timg::WDT_EN | timg::WDT_STG_MASK_ALL | timg::WDT_FLASHBOOT_MOD_EN));
    m.write32(base + timg::WDTWPROTECT as usize, 0);
    if m.read32(base + timg::WDTCONFIG0 as usize) & timg::WDT_EN != 0 { Err(Error::Hardware) } else { Ok(()) }
}

fn timg_feed<M: Mmio>(m: &M, base: usize) {
    m.write32(base + timg::WDTWPROTECT as usize, timg::WDT_KEY);
    m.write32(base + timg::WDTFEED as usize, 1);
    m.write32(base + timg::WDTWPROTECT as usize, 0);
}

impl<M: Mmio> Watchdogs<M> {
    /// Resolve bases through `plat` (so low-confidence chips yield `Err(Unsupported)` only for the missing blocks).
    pub fn new(m: M, plat: Platform) -> Self {
        Watchdogs { m, chip: plat.chip, timg: [plat.base(Periph::Timg0), plat.base(Periph::Timg1)], rwdt: plat.base(Periph::Rwdt) }
    }
    pub fn with_bases(m: M, chip: Chip, timg0: Option<usize>, timg1: Option<usize>, rwdt: Option<usize>) -> Self {
        Watchdogs { m, chip, timg: [timg0, timg1], rwdt }
    }

    pub fn disable_mwdt(&mut self, which: usize) -> Result<(), Error> {
        match self.timg.get(which).copied().flatten() {
            Some(b) => timg_disable(&self.m, b),
            None => Err(Error::Unsupported),
        }
    }

    /// Disable the RTC watchdog and put the super watchdog into auto-feed.
    pub fn disable_rwdt(&mut self) -> Result<(), Error> {
        let b = self.rwdt.ok_or(Error::Unsupported)?;
        let l = rwdt::layout(self.chip);
        let a = |o: u32| b + o as usize;
        self.m.write32(a(l.wprotect), l.key);
        let c = self.m.read32(a(l.config0));
        self.m.write32(a(l.config0), c & !(rwdt::WDT_EN | rwdt::WDT_STG_MASK_ALL));
        self.m.write32(a(l.wprotect), 0);
        // Super watchdog: let hardware feed it automatically (cheaper and safer than disabling).
        self.m.write32(a(l.swd_wprotect), l.swd_key);
        let sc = self.m.read32(a(l.swd_conf));
        self.m.write32(a(l.swd_conf), sc | rwdt::SWD_AUTO_FEED_EN);
        self.m.write32(a(l.swd_wprotect), 0);
        if self.m.read32(a(l.config0)) & rwdt::WDT_EN != 0 { Err(Error::Hardware) } else { Ok(()) }
    }

    /// Disable MWDT0, MWDT1 and the RWDT.  Blocks that do not exist on this platform/confidence are skipped; the first
    /// real hardware failure is returned after trying all.  `Ok(n)` = number of watchdogs disabled.
    pub fn disable_all_at_boot(&mut self) -> Result<usize, Error> {
        let mut n = 0;
        let mut err = None;
        for i in 0..2 {
            match self.disable_mwdt(i) {
                Ok(()) => n += 1,
                Err(Error::Unsupported) => {}
                Err(e) => err = err.or(Some(e)),
            }
        }
        match self.disable_rwdt() {
            Ok(()) => n += 1,
            Err(Error::Unsupported) => {}
            Err(e) => err = err.or(Some(e)),
        }
        match err {
            Some(e) => Err(e),
            None => Ok(n),
        }
    }

    /// Feed whichever watchdogs exist (for the period before they are disabled, or if the kernel chooses to keep one).
    pub fn feed_all(&mut self) {
        for b in self.timg.into_iter().flatten() {
            timg_feed(&self.m, b);
        }
        if let Some(b) = self.rwdt {
            let l = rwdt::layout(self.chip);
            self.m.write32(b + l.wprotect as usize, l.key);
            self.m.write32(b + l.feed as usize, 1);
            self.m.write32(b + l.wprotect as usize, 0);
        }
    }

    pub fn mwdt_enabled(&self, which: usize) -> Option<bool> {
        let b = self.timg.get(which).copied().flatten()?;
        Some(self.m.read32(b + timg::WDTCONFIG0 as usize) & timg::WDT_EN != 0)
    }
    pub fn rwdt_enabled(&self) -> Option<bool> {
        let b = self.rwdt?;
        Some(self.m.read32(b + rwdt::layout(self.chip).config0 as usize) & rwdt::WDT_EN != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use esp_regs::mock::MockMmio;

    const T0: usize = 0x6001_F000;
    const T1: usize = 0x6002_0000;
    const R: usize = 0x6000_8000;

    fn armed() -> (MockMmio, WdtHandle) {
        let (model, h) = WdtModel::new(vec![(T0 + 0x48, T0 + 0x64, T0 + 0x60, timg::WDT_KEY), (T1 + 0x48, T1 + 0x64, T1 + 0x60, timg::WDT_KEY), (R + 0x90, R + 0xA8, R + 0xA4, timg::WDT_KEY)], vec![(R + 0xAC, R + 0xB0, 0x8F1D_312A)]);
        let m = MockMmio::with_model(model);
        for b in [T0 + 0x48, T1 + 0x48, R + 0x90] {
            m.poke(b, timg::WDT_EN | (3 << 29) | (1 << 14) | 0x1234);
        }
        (m, h)
    }

    #[test]
    fn disables_all_three_c3() {
        let (m, h) = armed();
        let mut w = Watchdogs::with_bases(&m, Chip::C3, Some(T0), Some(T1), Some(R));
        assert_eq!(w.mwdt_enabled(0), Some(true));
        assert_eq!(w.disable_all_at_boot(), Ok(3));
        assert_eq!(w.mwdt_enabled(0), Some(false));
        assert_eq!(w.mwdt_enabled(1), Some(false));
        assert_eq!(w.rwdt_enabled(), Some(false));
        // unrelated config bits survive
        assert_eq!(m.peek(T0 + 0x48) & 0xFFF, 0x234);
        // protection re-locked, SWD auto-feed set
        assert_eq!(m.peek(T0 + 0x64), 0);
        assert_eq!(m.peek(R + 0xA8), 0);
        assert_ne!(m.peek(R + 0xAC) & rwdt::SWD_AUTO_FEED_EN, 0);
        assert_eq!(h.borrow().blocked_writes, 0);
    }

    #[test]
    fn missing_blocks_are_skipped_and_reported_by_count() {
        let (m, _h) = armed();
        let mut w = Watchdogs::with_bases(&m, Chip::C3, Some(T0), None, None);
        assert_eq!(w.disable_all_at_boot(), Ok(1));
        assert_eq!(w.disable_mwdt(1), Err(Error::Unsupported));
        assert_eq!(w.disable_rwdt(), Err(Error::Unsupported));
        assert_eq!(w.disable_mwdt(7), Err(Error::Unsupported));
    }

    #[test]
    fn stuck_enable_bit_is_reported() {
        let (m, h) = armed();
        h.borrow_mut().stuck_enabled.push(T1 + 0x48);
        let mut w = Watchdogs::with_bases(&m, Chip::C3, Some(T0), Some(T1), Some(R));
        assert_eq!(w.disable_all_at_boot(), Err(Error::Hardware));
        assert_eq!(w.mwdt_enabled(0), Some(false), "others still disabled");
        assert_eq!(w.rwdt_enabled(), Some(false));
    }

    #[test]
    fn feed_uses_unlock_sequence() {
        let (m, h) = armed();
        let mut w = Watchdogs::with_bases(&m, Chip::C3, Some(T0), None, Some(R));
        w.feed_all();
        assert_eq!(h.borrow().feeds, 2);
        assert_eq!(h.borrow().blocked_writes, 0);
        assert_eq!(m.peek(T0 + 0x64), 0);
    }

    #[test]
    fn model_really_blocks_without_unlock() {
        let (m, h) = armed();
        m.write32(T0 + 0x48, 0); // no unlock: must be ignored by the model
        assert_eq!(h.borrow().blocked_writes, 1);
        assert_ne!(m.peek(T0 + 0x48) & timg::WDT_EN, 0);
    }

    #[test]
    fn platform_floor_hides_p4() {
        let (m, _h) = armed();
        let mut w = Watchdogs::new(&m, Platform::new(Chip::P4));
        assert_eq!(w.disable_all_at_boot(), Ok(0));
    }
}
