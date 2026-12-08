// SPDX-License-Identifier: GPL-2.0-only
//! eFuse read-out (the shadow read registers; no programming).  MAC and chip revision for C3 and C6.
//! Layout from esptool (`MAC_EFUSE_REG = EFUSE_BASE + 0x44`, wafer version fields in BLOCK1 words 3 and 5), from memory.
use crate::{Chip, Error, Mmio};
use esp_regs::regs::efuse::BLOCK1;

pub struct Efuse<M: Mmio> {
    m: M,
    base: usize,
    chip: Chip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChipRev {
    pub major: u32,
    pub minor: u32,
}

impl<M: Mmio> Efuse<M> {
    pub fn new(m: M, base: usize, chip: Chip) -> Self {
        Efuse { m, base, chip }
    }
    fn blk1(&self, word: u32) -> u32 {
        self.m.read32(self.base + (BLOCK1 + 4 * word) as usize)
    }
    /// Factory MAC (EUI-48).  Returns `Err(Unsupported)` on chips whose layout is not provided.
    pub fn mac(&self) -> Result<[u8; 6], Error> {
        match self.chip {
            Chip::C3 | Chip::C6 => {}
            _ => return Err(Error::Unsupported),
        }
        let lo = self.blk1(0);
        let hi = self.blk1(1);
        // esptool: struct.pack(">II", mac1, mac0)[2:]
        Ok([(hi >> 8) as u8, hi as u8, (lo >> 24) as u8, (lo >> 16) as u8, (lo >> 8) as u8, lo as u8])
    }
    /// Silicon revision (wafer version).
    pub fn chip_rev(&self) -> Result<ChipRev, Error> {
        match self.chip {
            Chip::C3 => {
                let w3 = self.blk1(3);
                let w5 = self.blk1(5);
                let lo = (w3 >> 18) & 0x7;
                let hi = (w5 >> 23) & 0x1;
                Ok(ChipRev { major: (w5 >> 24) & 0x3, minor: (hi << 3) | lo })
            }
            Chip::C6 => {
                let w3 = self.blk1(3);
                Ok(ChipRev { major: (w3 >> 22) & 0x3, minor: (w3 >> 18) & 0xF })
            }
            _ => Err(Error::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp_regs::mock::MockMmio;
    const B: usize = 0x6000_8800;

    #[test]
    fn mac_byte_order_matches_esptool() {
        let m = MockMmio::new();
        m.poke(B + 0x44, 0x1122_3344);
        m.poke(B + 0x48, 0xFFFF_AABB); // upper 16 bits belong to other fields
        let e = Efuse::new(&m, B, Chip::C3);
        assert_eq!(e.mac().unwrap(), [0xAA, 0xBB, 0x11, 0x22, 0x33, 0x44]);
    }

    #[test]
    fn c3_revision_fields() {
        let m = MockMmio::new();
        m.poke(B + 0x44 + 12, 0b101 << 18);
        m.poke(B + 0x44 + 20, (1 << 23) | (1 << 24));
        let e = Efuse::new(&m, B, Chip::C3);
        assert_eq!(e.chip_rev().unwrap(), ChipRev { major: 1, minor: 13 });
        m.poke(B + 0x44 + 20, 0);
        m.poke(B + 0x44 + 12, 0);
        assert_eq!(e.chip_rev().unwrap(), ChipRev { major: 0, minor: 0 });
    }

    #[test]
    fn c6_rev_and_unsupported() {
        let m = MockMmio::new();
        m.poke(B + 0x44 + 12, (2 << 22) | (9 << 18));
        assert_eq!(Efuse::new(&m, B, Chip::C6).chip_rev().unwrap(), ChipRev { major: 2, minor: 9 });
        assert_eq!(Efuse::new(&m, B, Chip::P4).mac(), Err(Error::Unsupported));
        assert_eq!(Efuse::new(&m, B, Chip::C5).chip_rev(), Err(Error::Unsupported));
    }
}
