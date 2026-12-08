// SPDX-License-Identifier: GPL-2.0-only
//! Fallback table of well-known chips, used ONLY when SFDP is missing or unusable.  Entries come from memory of
//! public datasheets and have not been checked against hardware: see docs/NOR-ASSUMPTIONS.md.

use crate::params::*;

#[derive(Clone, Copy, Debug)]
pub struct Chip {
    pub mfr: u8,
    pub typ: u8,
    pub cap: u8,
    pub name: &'static str,
    pub vendor: Vendor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    Winbond,
    GigaDevice,
    Macronix,
    Xmc,
    Issi,
    Micron,
}

macro_rules! c {
    ($m:expr, $t:expr, $c:expr, $n:expr, $v:expr) => {
        Chip { mfr: $m, typ: $t, cap: $c, name: $n, vendor: $v }
    };
}
use Vendor::*;

pub const CHIPS: &[Chip] = &[
    c!(0xEF, 0x40, 0x14, "W25Q80", Winbond),
    c!(0xEF, 0x40, 0x15, "W25Q16", Winbond),
    c!(0xEF, 0x40, 0x16, "W25Q32", Winbond),
    c!(0xEF, 0x40, 0x17, "W25Q64", Winbond),
    c!(0xEF, 0x40, 0x18, "W25Q128", Winbond),
    c!(0xEF, 0x40, 0x19, "W25Q256", Winbond),
    c!(0xEF, 0x60, 0x16, "W25Q32FW", Winbond),
    c!(0xEF, 0x60, 0x17, "W25Q64FW", Winbond),
    c!(0xEF, 0x60, 0x18, "W25Q128FW", Winbond),
    c!(0xC8, 0x40, 0x14, "GD25Q80", GigaDevice),
    c!(0xC8, 0x40, 0x15, "GD25Q16", GigaDevice),
    c!(0xC8, 0x40, 0x16, "GD25Q32", GigaDevice),
    c!(0xC8, 0x40, 0x17, "GD25Q64", GigaDevice),
    c!(0xC8, 0x40, 0x18, "GD25Q128", GigaDevice),
    c!(0xC8, 0x40, 0x19, "GD25Q256", GigaDevice),
    c!(0xC8, 0x60, 0x17, "GD25LQ64", GigaDevice),
    c!(0xC8, 0x60, 0x18, "GD25LQ128", GigaDevice),
    c!(0xC2, 0x20, 0x14, "MX25L8005", Macronix),
    c!(0xC2, 0x20, 0x15, "MX25L1606E", Macronix),
    c!(0xC2, 0x20, 0x16, "MX25L3233F", Macronix),
    c!(0xC2, 0x20, 0x17, "MX25L6433F", Macronix),
    c!(0xC2, 0x20, 0x18, "MX25L12835F", Macronix),
    c!(0xC2, 0x20, 0x19, "MX25L25635F", Macronix),
    c!(0x20, 0x40, 0x15, "XM25QH16", Xmc),
    c!(0x20, 0x40, 0x16, "XM25QH32", Xmc),
    c!(0x20, 0x40, 0x17, "XM25QH64", Xmc),
    c!(0x20, 0x40, 0x18, "XM25QH128", Xmc),
    c!(0x9D, 0x60, 0x15, "IS25LP016", Issi),
    c!(0x9D, 0x60, 0x16, "IS25LP032", Issi),
    c!(0x9D, 0x60, 0x17, "IS25LP064", Issi),
    c!(0x9D, 0x60, 0x18, "IS25LP128", Issi),
    c!(0x20, 0xBA, 0x16, "N25Q032A", Micron),
    c!(0x20, 0xBA, 0x17, "N25Q064A", Micron),
    c!(0x20, 0xBA, 0x18, "N25Q128A", Micron),
    c!(0x20, 0xBA, 0x19, "N25Q256A", Micron),
];

pub fn lookup(mfr: u8, typ: u8, cap: u8) -> Option<&'static Chip> {
    CHIPS.iter().find(|c| c.mfr == mfr && c.typ == typ && c.cap == cap)
}

/// Capacity from the JEDEC capacity code (2^code bytes), the convention of all vendors listed above.
pub fn capacity_from_code(code: u8) -> Option<u32> {
    if (12..=31).contains(&code) { Some(1u32 << code) } else { None }
}

fn rc(opcode: u8, dummy: u8, al: u8, dl: u8) -> Option<ReadCmd> {
    Some(ReadCmd { opcode, dummy_clocks: dummy, addr_lines: al, data_lines: dl })
}

/// Parameters for a chip: either a table entry (`chip = Some`) or the conservative generic model.
pub fn params_for(chip: Option<&Chip>, capacity: u32, source: Source) -> Params {
    let v = chip.map(|c| c.vendor);
    let e = |size: u32, opcode: u8| Some(EraseType { size, opcode, max_us: default_erase_us(size) });
    let (qe, protect, flag_status) = match v {
        Some(Macronix) => (Qe::Sr1Bit6, ProtectModel::MACRONIX, false),
        Some(Micron) => (Qe::None, ProtectModel { bp_bits: 3, tb_mask: 0x20, sec_mask: 0 }, true),
        Some(Winbond) | Some(GigaDevice) | Some(Xmc) => (Qe::Sr2Bit1Wrsr, ProtectModel::WINBOND, false),
        Some(Issi) => (Qe::Sr1Bit6, ProtectModel { bp_bits: 4, tb_mask: 0, sec_mask: 0 }, false),
        None => (Qe::Unsupported, ProtectModel::GENERIC, false),
    };
    let known = v.is_some();
    let big = capacity > 1 << 24;
    Params {
        source,
        capacity,
        page_size: 256,
        addr_support: if big { 1 } else { 0 },
        erase: [e(4096, 0x20), e(32768, 0x52), e(65536, 0xD8), None],
        dual112: if known { rc(0x3B, 8, 1, 2) } else { None },
        dual122: if known { rc(0xBB, 4, 2, 2) } else { None },
        quad114: if known && v != Some(Micron) { rc(0x6B, 8, 1, 4) } else { None },
        quad144: if known && v != Some(Micron) { rc(0xEB, 6, 4, 4) } else { None },
        qe,
        enter4: if big { Enter4::WrenB7 } else { Enter4::None },
        exit4_wren: true,
        exit4: big,
        suspend: match v {
            None => None,
            Some(Macronix) => Some(Suspend { erase_suspend: 0xB0, erase_resume: 0x30, prog_suspend: 0xB0, prog_resume: 0x30 }),
            Some(_) => Some(Suspend { erase_suspend: 0x75, erase_resume: 0x7A, prog_suspend: 0x75, prog_resume: 0x7A }),
        },
        deep_pd: if known && v != Some(Micron) { Some(DeepPd { enter: 0xB9, exit: 0xAB, exit_delay_us: 30 }) } else { None },
        protect,
        flag_status,
        page_prog_max_us: DEFAULT_PAGE_US,
        chip_erase_max_us: DEFAULT_CHIP_ERASE_US,
        quad_program: false,
    }
}
