// SPDX-License-Identifier: GPL-2.0-only
//! Chip identities, memory maps and the peripheral base table.  ALL values are from memory (no TRM was available);
//! `Conf` says how sure the author is.  `docs/ESP-UNVERIFIED.md` lists every entry that is not `High` and a unit test
//! checks that the list stays in step with this table.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Chip {
    C3,
    C5,
    C6,
    P4,
}

impl Chip {
    pub const ALL: [Chip; 4] = [Chip::C3, Chip::C5, Chip::C6, Chip::P4];
    pub const fn name(self) -> &'static str {
        match self {
            Chip::C3 => "ESP32-C3",
            Chip::C5 => "ESP32-C5",
            Chip::C6 => "ESP32-C6",
            Chip::P4 => "ESP32-P4",
        }
    }
    /// `chip_id` in the app-image extended header (esp_image_format.h).  C5 = 23 is the least certain.
    pub const fn image_chip_id(self) -> u16 {
        match self {
            Chip::C3 => 5,
            Chip::C6 => 13,
            Chip::P4 => 18,
            Chip::C5 => 23,
        }
    }
    pub fn from_image_chip_id(id: u16) -> Option<Chip> {
        Chip::ALL.into_iter().find(|c| c.image_chip_id() == id)
    }
    /// Flash offset of the second-stage bootloader (C5/P4: 0x2000; C3/C6: 0).  From memory.
    pub const fn bootloader_offset(self) -> u32 {
        match self {
            Chip::C3 | Chip::C6 => 0,
            Chip::C5 | Chip::P4 => 0x2000,
        }
    }
    /// Cargo target triple the kernel uses.
    pub const fn rust_target(self) -> &'static str {
        match self {
            Chip::C3 => "riscv32imc-unknown-none-elf",
            Chip::C5 | Chip::C6 => "riscv32imac-unknown-none-elf",
            Chip::P4 => "riscv32imafc-unknown-none-elf",
        }
    }
    /// `true` if the core has the A (atomic) extension.  The C3 does NOT.
    pub const fn has_atomics(self) -> bool {
        !matches!(self, Chip::C3)
    }
    /// SYSTIMER tick rate (all four: 16 MHz, from memory).
    pub const fn systimer_hz(self) -> u32 {
        16_000_000
    }
    /// Number of GPIO pads the driver will touch (only pins < 32 are reachable through the single-bank driver).
    pub const fn gpio_pins(self) -> u8 {
        match self {
            Chip::C3 => 22,
            Chip::C5 => 29,
            Chip::C6 => 31,
            Chip::P4 => 32, // P4 has 55; the second bank is not driven
        }
    }
}

/// How sure the author is of an address or layout.  Ordered; `Unknown` means no value is provided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Conf {
    Unknown,
    /// Pure family-resemblance guess (same as a sibling chip); do not use on hardware without checking.
    Guess,
    Low,
    Medium,
    /// Remembered clearly (still "from memory, verify against the TRM").
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Periph {
    Uart0,
    Uart1,
    Gpio,
    IoMux,
    SysTimer,
    Timg0,
    Timg1,
    /// C3: RTC_CNTL (holds the RTC watchdog); C5/C6/P4: LP_WDT.
    Rwdt,
    Rng,
    Efuse,
    /// Interrupt matrix (source -> CPU line mapping registers).
    IntMtx,
    /// CPU-side interrupt controller (C3: part of the INTMTX block; C5/C6: PLIC_MX).  P4 uses a CLIC and is not driven.
    IntCpu,
    I2c0,
    Spi1,
    Spi2,
    /// C3 SYSTEM block (clock gating / reset).  C5/C6/P4 use PCR / HP_SYS_CLKRST: not provided.
    SysClk,
}

impl Periph {
    pub const ALL: [Periph; 16] = [
        Periph::Uart0,
        Periph::Uart1,
        Periph::Gpio,
        Periph::IoMux,
        Periph::SysTimer,
        Periph::Timg0,
        Periph::Timg1,
        Periph::Rwdt,
        Periph::Rng,
        Periph::Efuse,
        Periph::IntMtx,
        Periph::IntCpu,
        Periph::I2c0,
        Periph::Spi1,
        Periph::Spi2,
        Periph::SysClk,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Periph::Uart0 => "Uart0",
            Periph::Uart1 => "Uart1",
            Periph::Gpio => "Gpio",
            Periph::IoMux => "IoMux",
            Periph::SysTimer => "SysTimer",
            Periph::Timg0 => "Timg0",
            Periph::Timg1 => "Timg1",
            Periph::Rwdt => "Rwdt",
            Periph::Rng => "Rng",
            Periph::Efuse => "Efuse",
            Periph::IntMtx => "IntMtx",
            Periph::IntCpu => "IntCpu",
            Periph::I2c0 => "I2c0",
            Periph::Spi1 => "Spi1",
            Periph::Spi2 => "Spi2",
            Periph::SysClk => "SysClk",
        }
    }
}

use Conf::*;

/// Peripheral base address and confidence.  `None` = not provided.
pub fn periph(chip: Chip, p: Periph) -> Option<(usize, Conf)> {
    use Periph::*;
    let r = match chip {
        Chip::C3 => match p {
            Uart0 => (0x6000_0000, High),
            Uart1 => (0x6001_0000, High),
            Spi1 => (0x6000_2000, High),
            Gpio => (0x6000_4000, High),
            Rwdt => (0x6000_8000, High),
            Efuse => (0x6000_8800, High),
            IoMux => (0x6000_9000, High),
            I2c0 => (0x6001_3000, High),
            Timg0 => (0x6001_F000, High),
            Timg1 => (0x6002_0000, High),
            SysTimer => (0x6002_3000, High),
            Spi2 => (0x6002_4000, High),
            Rng => (0x6002_60B0, Medium),
            SysClk => (0x600C_0000, High),
            IntMtx => (0x600C_2000, High),
            IntCpu => (0x600C_2000, Medium), // same block as INTMTX on the C3
        },
        Chip::C6 => match p {
            Uart0 => (0x6000_0000, High),
            Uart1 => (0x6000_1000, High),
            Spi1 => (0x6000_2000, Medium),
            I2c0 => (0x6000_4000, Medium),
            Timg0 => (0x6000_8000, Medium),
            Timg1 => (0x6000_9000, Medium),
            SysTimer => (0x6000_A000, Medium),
            IntMtx => (0x6001_0000, Medium),
            Spi2 => (0x6008_1000, Medium),
            IoMux => (0x6009_0000, Medium),
            Gpio => (0x6009_1000, Medium),
            Efuse => (0x600B_0800, Medium),
            Rwdt => (0x600B_1C00, Medium),
            Rng => (0x600B_2808, Low),
            IntCpu => (0x2000_1000, Medium),
            SysClk => return None,
        },
        // C5 shares the C6 generation; addresses below are the C6 ones carried over by resemblance.  Treat as Guess.
        Chip::C5 => match p {
            Uart0 => (0x6000_0000, Low),
            Uart1 => (0x6000_1000, Guess),
            Spi1 => (0x6000_2000, Guess),
            I2c0 => (0x6000_4000, Guess),
            Timg0 => (0x6000_8000, Guess),
            Timg1 => (0x6000_9000, Guess),
            SysTimer => (0x6000_A000, Guess),
            IntMtx => (0x6001_0000, Guess),
            Spi2 => (0x6008_1000, Guess),
            IoMux => (0x6009_0000, Guess),
            Gpio => (0x6009_1000, Guess),
            Efuse => (0x600B_4800, Guess),
            Rwdt => (0x600B_1C00, Guess),
            Rng => (0x600B_2808, Guess),
            IntCpu => (0x2000_1000, Guess),
            SysClk => return None,
        },
        // P4: peripherals live at 0x500x_xxxx.  Everything is low confidence; no INTMTX/CLIC, eFuse, RNG, SPI2 provided.
        Chip::P4 => match p {
            Uart0 => (0x500C_A000, Low),
            Uart1 => (0x500C_B000, Low),
            Timg0 => (0x500C_2000, Low),
            Timg1 => (0x500C_3000, Low),
            SysTimer => (0x500D_E000, Low),
            Gpio => (0x500E_0000, Low),
            IoMux => (0x500E_1000, Low),
            I2c0 => (0x500C_E000, Guess),
            _ => return None,
        },
    };
    Some(r)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub base: u32,
    pub len: u32,
}

impl Region {
    pub const fn new(base: u32, len: u32) -> Self {
        Region { base, len }
    }
    pub const fn end(self) -> u32 {
        self.base.wrapping_add(self.len)
    }
    pub const fn contains(self, a: u32) -> bool {
        a >= self.base && (a - self.base) < self.len
    }
    /// `[a, a+len)` lies completely inside (overflow-safe).
    pub const fn contains_range(self, a: u32, len: u32) -> bool {
        if len == 0 {
            return self.contains(a) || a == self.end();
        }
        let e = a as u64 + len as u64;
        a >= self.base && e <= self.base as u64 + self.len as u64
    }
}

/// Address-space facts the loader and linker scripts need.
#[derive(Clone, Copy, Debug)]
pub struct MemMap {
    /// Flash-mapped instruction window (cache/MMU).
    pub irom: Region,
    /// Flash-mapped data window.  Same as `irom` on C5/C6 (unified window); P4: one window for flash and PSRAM.
    pub drom: Region,
    /// Internal SRAM as seen by the instruction bus.
    pub iram: Region,
    /// Internal SRAM as seen by the data bus.  Same as `iram` where SRAM is unified (C5/C6/P4).
    pub dram: Region,
    pub rom: Region,
    /// LP / RTC fast memory (survives light sleep).
    pub lp_ram: Region,
    pub conf: Conf,
}

pub const fn memmap(chip: Chip) -> MemMap {
    match chip {
        Chip::C3 => MemMap {
            irom: Region::new(0x4200_0000, 0x0080_0000),
            drom: Region::new(0x3C00_0000, 0x0080_0000),
            iram: Region::new(0x4037_C000, 0x0006_4000),
            dram: Region::new(0x3FC7_C000, 0x0006_4000),
            rom: Region::new(0x4000_0000, 0x0006_0000),
            lp_ram: Region::new(0x5000_0000, 0x2000),
            conf: High,
        },
        Chip::C6 => MemMap {
            irom: Region::new(0x4200_0000, 0x0200_0000),
            drom: Region::new(0x4200_0000, 0x0200_0000),
            iram: Region::new(0x4080_0000, 0x0008_0000),
            dram: Region::new(0x4080_0000, 0x0008_0000),
            rom: Region::new(0x4000_0000, 0x0005_0000),
            lp_ram: Region::new(0x5000_0000, 0x4000),
            conf: Medium,
        },
        Chip::C5 => MemMap {
            irom: Region::new(0x4200_0000, 0x0200_0000),
            drom: Region::new(0x4200_0000, 0x0200_0000),
            iram: Region::new(0x4080_0000, 0x0006_0000),
            dram: Region::new(0x4080_0000, 0x0006_0000),
            rom: Region::new(0x4000_0000, 0x0005_0000),
            lp_ram: Region::new(0x5000_0000, 0x4000),
            conf: Low,
        },
        Chip::P4 => MemMap {
            irom: Region::new(0x4000_0000, 0x0C00_0000),
            drom: Region::new(0x4000_0000, 0x0C00_0000),
            iram: Region::new(0x4FF0_0000, 0x000C_0000),
            dram: Region::new(0x4FF0_0000, 0x000C_0000),
            rom: Region::new(0x4FC0_0000, 0x0002_0000),
            lp_ram: Region::new(0x5030_0000, 0x8000),
            conf: Low,
        },
    }
}

impl MemMap {
    /// Address lies in a flash-mapped (cache/MMU) window, so the bootloader must map it from flash.
    pub const fn is_flash_mapped(&self, a: u32) -> bool {
        self.irom.contains(a) || self.drom.contains(a)
    }
    pub const fn is_flash_mapped_range(&self, a: u32, len: u32) -> bool {
        self.irom.contains_range(a, len) || self.drom.contains_range(a, len)
    }
    pub const fn is_internal_ram_range(&self, a: u32, len: u32) -> bool {
        self.iram.contains_range(a, len) || self.dram.contains_range(a, len) || self.lp_ram.contains_range(a, len)
    }
    /// Translate a data-bus SRAM address to the instruction-bus alias (identity where unified).
    pub const fn dram_to_iram(&self, a: u32) -> u32 {
        if self.dram.contains(a) { a - self.dram.base + self.iram.base } else { a }
    }
}

/// Peripheral lookup with a minimum confidence floor.
#[derive(Clone, Copy, Debug)]
pub struct Platform {
    pub chip: Chip,
    pub min_conf: Conf,
}

impl Platform {
    /// Default floor: `Medium`.  This refuses P4, C5 and the low-confidence entries unless the caller lowers the floor
    /// explicitly with [`Platform::with_min_conf`] for bring-up on a board the human has checked.
    pub const fn new(chip: Chip) -> Self {
        Platform { chip, min_conf: Medium }
    }
    pub const fn with_min_conf(chip: Chip, min_conf: Conf) -> Self {
        Platform { chip, min_conf }
    }
    pub fn base(&self, p: Periph) -> Option<usize> {
        match periph(self.chip, p) {
            Some((a, c)) if c >= self.min_conf => Some(a),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn regions() {
        let r = Region::new(0x1000, 0x100);
        assert!(r.contains(0x1000) && r.contains(0x10ff) && !r.contains(0x1100) && !r.contains(0xfff));
        assert!(r.contains_range(0x1000, 0x100));
        assert!(!r.contains_range(0x1000, 0x101));
        assert!(!r.contains_range(u32::MAX - 2, 8));
        let top = Region::new(0xFFFF_F000, 0x1000);
        assert!(top.contains_range(0xFFFF_F000, 0x1000));
    }
    #[test]
    fn c3_alias() {
        let m = memmap(Chip::C3);
        assert_eq!(m.dram_to_iram(0x3FC8_0000), 0x4038_0000);
        assert!(m.is_flash_mapped(0x4200_0020) && m.is_flash_mapped(0x3C00_0020) && !m.is_flash_mapped(0x4038_0000));
        let c6 = memmap(Chip::C6);
        assert_eq!(c6.dram_to_iram(0x4080_1000), 0x4080_1000);
    }
    #[test]
    fn platform_floor() {
        assert_eq!(Platform::new(Chip::C3).base(Periph::Uart0), Some(0x6000_0000));
        assert_eq!(Platform::new(Chip::P4).base(Periph::Uart0), None);
        assert_eq!(Platform::with_min_conf(Chip::P4, Conf::Low).base(Periph::Uart0), Some(0x500C_A000));
        assert_eq!(Platform::new(Chip::C3).base(Periph::Spi2), Some(0x6002_4000));
        assert_eq!(Platform::with_min_conf(Chip::P4, Conf::Guess).base(Periph::Efuse), None);
    }
    #[test]
    fn bases_aligned_and_distinct() {
        for c in Chip::ALL {
            let mut seen = std::vec::Vec::new();
            for p in Periph::ALL {
                if let Some((a, _)) = periph(c, p) {
                    assert_eq!(a % 4, 0);
                    // IntCpu intentionally aliases IntMtx on the C3
                    if !(c == Chip::C3 && p == Periph::IntCpu) {
                        assert!(!seen.contains(&a), "{c:?} {p:?} duplicate base");
                        seen.push(a);
                    }
                }
            }
        }
    }
    #[test]
    fn chip_ids() {
        for c in Chip::ALL {
            assert_eq!(Chip::from_image_chip_id(c.image_chip_id()), Some(c));
        }
        assert_eq!(Chip::from_image_chip_id(999), None);
    }
    /// Keep docs/ESP-UNVERIFIED.md complete: every non-High table entry must be named there as `Chip/Periph`.
    #[test]
    fn unverified_doc_covers_table() {
        let doc: String = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/ESP-UNVERIFIED.md"))
            .expect("docs/ESP-UNVERIFIED.md");
        for c in Chip::ALL {
            for p in Periph::ALL {
                if let Some((_, conf)) = periph(c, p) {
                    if conf != High {
                        let key = std::format!("{:?}/{}", c, p.name());
                        assert!(doc.contains(&key), "missing {key} in ESP-UNVERIFIED.md");
                    }
                }
            }
        }
        for c in Chip::ALL {
            if memmap(c).conf != High {
                let key = std::format!("{:?}/MemMap", c);
                assert!(doc.contains(&key), "missing {key}");
            }
        }
    }
}
