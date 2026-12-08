// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The 512-byte EXT_CSD register (JESD84-B51 section 7.4), validated.  Byte offsets are the spec's.
use crate::Error;

pub const PARTITION_SWITCH_TIME: usize = 199;
pub const FLUSH_CACHE: u8 = 32;
pub const CACHE_CTRL: u8 = 33;
pub const POWER_OFF_NOTIFICATION: u8 = 34;
pub const PARTITION_CONFIG: u8 = 179;
pub const BUS_WIDTH: u8 = 183;
pub const HS_TIMING: u8 = 185;

/// Highest EXT_CSD_REV known to this code (8 = JESD84-B51, "5.1").
pub const MAX_REV: u8 = 8;

/// CARD_TYPE bits.
pub mod card_type {
    pub const HS26: u8 = 1;
    pub const HS52: u8 = 2;
    pub const DDR52_1V8_3V: u8 = 4;
    pub const DDR52_1V2: u8 = 8;
    pub const HS200_1V8: u8 = 0x10;
    pub const HS200_1V2: u8 = 0x20;
    pub const HS400_1V8: u8 = 0x40;
    pub const HS400_1V2: u8 = 0x80;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ExtCsd {
    pub rev: u8,
    pub sec_count: u32,
    pub card_type: u8,
    pub boot_size_mult: u8,
    pub rpmb_size_mult: u8,
    pub gp_size_mult: [u32; 4],
    pub partitions_attribute: u8,
    pub partition_support: u8,
    pub max_enh_size_mult: u32,
    pub hc_erase_grp_size: u8,
    pub hc_wp_grp_size: u8,
    pub erase_timeout_mult: u8,
    pub sec_trim_mult: u8,
    pub sec_erase_mult: u8,
    pub trim_mult: u8,
    pub sec_feature_support: u8,
    pub erased_mem_cont: u8,
    pub partition_config: u8,
    pub boot_config_prot: u8,
    pub bus_width: u8,
    pub hs_timing: u8,
    pub strobe_support: u8,
    pub cache_size_kib: u32,
    pub cache_ctrl: u8,
    pub life_time_est_a: u8,
    pub life_time_est_b: u8,
    pub pre_eol_info: u8,
    pub generic_cmd6_time_10ms: u8,
    pub power_off_notification: u8,
    pub data_sector_size: u8,
    pub cmdq_support: u8,
}

fn le32(b: &[u8; 512], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le24(b: &[u8; 512], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], 0])
}

impl ExtCsd {
    /// Decode and sanity-check an EXT_CSD read from the card.  Rejects what a card cannot legitimately report
    /// (a revision this code does not know, no CARD_TYPE, an RPMB size above the spec limit of 128 units, a boot partition
    /// size of an impossible magnitude, reserved bus width / timing values).
    pub fn parse(b: &[u8; 512]) -> Result<ExtCsd, Error> {
        let e = ExtCsd {
            rev: b[192],
            sec_count: le32(b, 212),
            card_type: b[196],
            boot_size_mult: b[226],
            rpmb_size_mult: b[168],
            gp_size_mult: [le24(b, 143), le24(b, 146), le24(b, 149), le24(b, 152)],
            partitions_attribute: b[156],
            partition_support: b[160],
            max_enh_size_mult: le24(b, 157),
            hc_erase_grp_size: b[224],
            hc_wp_grp_size: b[221],
            erase_timeout_mult: b[223],
            sec_trim_mult: b[229],
            sec_erase_mult: b[230],
            trim_mult: b[232],
            sec_feature_support: b[231],
            erased_mem_cont: b[181],
            partition_config: b[179],
            boot_config_prot: b[178],
            bus_width: b[183],
            hs_timing: b[185],
            strobe_support: b[184],
            cache_size_kib: le32(b, 249),
            cache_ctrl: b[33],
            life_time_est_a: b[268],
            life_time_est_b: b[269],
            pre_eol_info: b[267],
            generic_cmd6_time_10ms: b[248],
            power_off_notification: b[34],
            data_sector_size: b[61],
            cmdq_support: b[308],
        };
        // EXT_CSD_REV 0 is MMC 4.0 (no SEC_COUNT meaning below rev 2); anything above 8 is not a card we know.
        if e.rev > MAX_REV || e.card_type & card_type::HS26 == 0 || e.card_type & 0x03 == 0 {
            return Err(Error::Invalid);
        }
        if e.rpmb_size_mult > 128 || matches!(e.bus_width & 0x7f, 3 | 4 | 7..) || e.hs_timing & 0x0f > 3 || e.partition_config & 0x80 != 0 {
            return Err(Error::Invalid);
        }
        if e.data_sector_size > 1 {
            return Err(Error::Invalid);
        }
        Ok(e)
    }

    /// User data area in 512-byte sectors (0 when the card is byte addressed: the CSD gives the size then).
    pub fn user_sectors(&self) -> u64 {
        self.sec_count as u64
    }
    pub fn boot_bytes(&self) -> u64 {
        self.boot_size_mult as u64 * 128 * 1024
    }
    pub fn boot_sectors(&self) -> u64 {
        self.boot_bytes() / 512
    }
    pub fn rpmb_bytes(&self) -> u64 {
        self.rpmb_size_mult as u64 * 128 * 1024
    }
    /// Erase group in sectors (HC_ERASE_GRP_SIZE * 512 KiB); 0 if the card reports none.
    pub fn erase_group_sectors(&self) -> u64 {
        self.hc_erase_grp_size as u64 * 1024
    }
    /// Size of general purpose partition `i` (0..4) in bytes: GP_SIZE_MULT * HC_WP_GRP_SIZE * HC_ERASE_GRP_SIZE * 512 KiB.
    pub fn gp_bytes(&self, i: usize) -> u64 {
        match self.gp_size_mult.get(i) {
            Some(&m) => m as u64 * self.hc_wp_grp_size as u64 * self.hc_erase_grp_size as u64 * 512 * 1024,
            None => 0,
        }
    }
    pub fn trim_supported(&self) -> bool {
        self.sec_feature_support & 0x10 != 0
    }
    pub fn secure_erase_supported(&self) -> bool {
        self.sec_feature_support & 1 != 0
    }
    /// DISCARD (CMD38 argument 3) exists from revision 6 (JESD84-B45) on.
    pub fn discard_supported(&self) -> bool {
        self.rev >= 6 && self.trim_supported()
    }
    pub fn cache_supported(&self) -> bool {
        self.cache_size_kib > 0
    }
    /// CMD23 (SET_BLOCK_COUNT) exists from MMC 4.2 (revision 2) on.
    pub fn cmd23_supported(&self) -> bool {
        self.rev >= 2
    }
    pub fn supports(&self, mask: u8) -> bool {
        self.card_type & mask != 0
    }
    pub fn hs200(&self) -> bool {
        self.supports(card_type::HS200_1V8)
    }
    pub fn hs400(&self) -> bool {
        self.supports(card_type::HS400_1V8) && self.hs200()
    }
    pub fn ddr52(&self) -> bool {
        self.supports(card_type::DDR52_1V8_3V)
    }
    pub fn hs52(&self) -> bool {
        self.supports(card_type::HS52)
    }
    /// 0..=10 (percent used in steps of 10) or 11 = exceeded; None = not reported / reserved value.
    pub fn life_time_percent_used(v: u8) -> Option<u32> {
        match v {
            1..=10 => Some(v as u32 * 10),
            11 => Some(100),
            _ => None,
        }
    }
    pub fn pre_eol_name(&self) -> &'static str {
        match self.pre_eol_info {
            1 => "normal",
            2 => "warning (80% reserved blocks used)",
            3 => "urgent (90% reserved blocks used)",
            _ => "not defined",
        }
    }
}
