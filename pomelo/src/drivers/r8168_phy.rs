// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Per-generation PHY parameter tables of the RTL8168/RTL8101 family (see `r8168.rs`).
//!
//! Transcribed from Linux `r8169_phy_config.c` (GPL-2.0, Realtek and the r8169 contributors);
//! the function names in the comments are Linux's.  The numbers are Realtek's tuning values for
//! the integrated PHY and have no other documentation.  UNTESTED ON REAL HARDWARE.

use super::igb::pause_us;
use super::r8168::{Cfg, Hw};
use super::r8169::Rtl;

/// `(register, value)` writes, in order, including the page selector (register 0x1f).
type Batch = &'static [(u32, u16)];

const D1_INIT_0: Batch = &[
    // Channel estimation
    (0x1f, 0x0001),
    (0x06, 0x4064),
    (0x07, 0x2863),
    (0x08, 0x059c),
    (0x09, 0x26b4),
    (0x0a, 0x6a19),
    (0x0b, 0xdcc8),
    (0x10, 0xf06d),
    (0x14, 0x7f68),
    (0x18, 0x7fd9),
    (0x1c, 0xf0ff),
    (0x1d, 0x3d9c),
    (0x1f, 0x0003),
    (0x12, 0xf49f),
    (0x13, 0x070b),
    (0x1a, 0x05ad),
    (0x14, 0x94c0),
    // Tx error issue: enhance line driver power
    (0x1f, 0x0002),
    (0x06, 0x5561),
    (0x1f, 0x0005),
    (0x05, 0x8332),
    (0x06, 0x5561),
    // Can not link to 1 Gb/s with a bad cable: decrease the SNR threshold
    (0x1f, 0x0001),
    (0x17, 0x0cc0),
    (0x1f, 0x0000),
    (0x0d, 0xf880),
];

const C1: Batch = &[
    (0x1f, 0x0001),
    (0x12, 0x2300),
    (0x1f, 0x0002),
    (0x00, 0x88d4),
    (0x01, 0x82b1),
    (0x03, 0x7002),
    (0x08, 0x9e30),
    (0x09, 0x01f0),
    (0x0a, 0x5500),
    (0x0c, 0x00c8),
    (0x1f, 0x0003),
    (0x12, 0xc096),
    (0x16, 0x000a),
    (0x1f, 0x0000),
    (0x1f, 0x0000),
    (0x09, 0x2000),
    (0x09, 0x0000),
];

const C2: Batch = &[
    (0x1f, 0x0001),
    (0x12, 0x2300),
    (0x03, 0x802f),
    (0x02, 0x4f02),
    (0x01, 0x0409),
    (0x00, 0xf099),
    (0x04, 0x9800),
    (0x04, 0x9000),
    (0x1d, 0x3d98),
    (0x1f, 0x0002),
    (0x0c, 0x7eb8),
    (0x06, 0x0761),
    (0x1f, 0x0003),
    (0x16, 0x0f0a),
    (0x1f, 0x0000),
];

const C3: Batch = &[(0x1f, 0x0001), (0x12, 0x2300), (0x1d, 0x3d98), (0x1f, 0x0002), (0x0c, 0x7eb8), (0x06, 0x5461), (0x1f, 0x0003), (0x16, 0x0f0a), (0x1f, 0x0000)];

const E1: Batch = &[
    // Channel estimation fine tune
    (0x1f, 0x0001),
    (0x0b, 0x6c20),
    (0x07, 0x2872),
    (0x1c, 0xefff),
    (0x1f, 0x0003),
    (0x14, 0x6420),
    (0x1f, 0x0000),
];

const R8102E: Batch = &[(0x1f, 0x0003), (0x08, 0x441d), (0x01, 0x9100), (0x1f, 0x0000)];
const R8106E: Batch = &[(0x1f, 0x0004), (0x10, 0xc07f), (0x19, 0x7030), (0x1f, 0x0000)];

impl<R: Rtl, C: Cfg> Hw<R, C> {
    fn batch(&self, b: Batch) {
        for &(reg, val) in b {
            self.phy_write(reg, val);
        }
    }

    fn d_modify_extpage(&self, extpage: u16, reg: u32, mask: u16, val: u16) {
        let old = self.phy_read(0x1f).unwrap_or(0);
        if old != 7 {
            self.phy_write(0x1f, 7);
        }
        self.phy_write(0x1e, extpage);
        self.phy_modify(reg, mask, val);
        self.phy_write(0x1f, old);
    }

    fn d_phy_param(&self, parm: u16, mask: u16, val: u16) {
        let old = self.phy_read(0x1f).unwrap_or(0);
        if old != 5 {
            self.phy_write(0x1f, 5);
        }
        self.phy_write(0x05, parm);
        self.phy_modify(0x06, mask, val);
        self.phy_write(0x1f, old);
    }

    fn g_phy_param(&self, parm: u16, mask: u16, val: u16) {
        let old = self.phy_read(0x1f).unwrap_or(0);
        if old != 0x0a43 {
            self.phy_write(0x1f, 0x0a43);
        }
        self.phy_write(0x13, parm);
        self.phy_modify(0x14, mask, val);
        self.phy_write(0x1f, old);
    }

    fn eee_8168f(&self) {
        self.d_modify_extpage(0x0020, 0x15, 0, 1 << 8);
        self.d_phy_param(0x8b85, 0, 1 << 13);
    }
    fn eee_8168g(&self) {
        self.phy_modify_paged(0x0a43, 0x11, 0, 1 << 4);
    }

    fn g_disable_aldps(&self) {
        self.phy_modify_paged(0x0a43, 0x10, 1 << 2, 0);
    }
    fn g_enable_gphy_10m(&self) {
        self.phy_modify_paged(0x0a44, 0x11, 0, 1 << 11);
    }
    fn g_adjust_10m_aldps(&self) {
        self.phy_modify_paged(0x0bcc, 0x14, 1 << 8, 0);
        self.phy_modify_paged(0x0a44, 0x11, 0, (1 << 7) | (1 << 6));
        self.g_phy_param(0x8084, 0x6000, 0x0000);
        self.phy_modify_paged(0x0a43, 0x10, 0x0000, 0x1003);
    }

    /// Linux `rtl8168h_2_get_adc_bias_ioffset`.
    fn adc_bias_ioffset(&self) -> u16 {
        self.mac_ocp_write(0xdd02, 0x807d);
        let data1 = self.mac_ocp_read(0xdd02);
        let data2 = self.mac_ocp_read(0xdd00);
        let mut ioffset = (data2 >> 1) & 0x7ff8;
        ioffset |= data2 & 0x0007;
        if data1 & (1 << 7) != 0 {
            ioffset |= 1 << 15;
        }
        ioffset
    }

    /// Linux `rtl8168d_apply_firmware_cond`.
    fn d_apply_firmware_cond(&self, val: u16) {
        self.phy_write(0x1f, 0x0005);
        self.phy_write(0x05, 0x001b);
        let reg_val = self.phy_read(0x06).unwrap_or(0);
        self.phy_write(0x1f, 0x0000);
        if reg_val != val {
            println!("r8168: chipset not ready for firmware, XID={:#x}", self.xid);
        } else {
            self.apply_firmware();
        }
    }

    fn d_1_common(&self) {
        self.phy_write_paged(0x0002, 0x05, 0x669a);
        self.d_phy_param(0x8330, 0xffff, 0x669a);
        self.phy_write(0x1f, 0x0002);
        let mut val = self.phy_read(0x0d).unwrap_or(0);
        if val & 0x00ff != 0x006c {
            val &= 0xff00;
            for s in [0x0065u16, 0x0066, 0x0067, 0x0068, 0x0069, 0x006a, 0x006b, 0x006c] {
                self.phy_write(0x0d, val | s);
            }
        }
    }

    fn f_common(&self) {
        // rtl8168f_hw_phy_config
        // For 4-corner performance improve
        self.d_phy_param(0x8b80, 0x0000, 0x0006);
        // PHY auto speed down
        self.d_modify_extpage(0x002d, 0x18, 0x0000, 0x0010);
        self.phy_set_bits(0x14, 1 << 15);
        // Improve 10M EEE waveform
        self.d_phy_param(0x8b86, 0x0000, 0x0001);
        self.eee_8168f();
    }

    /// Linux `r8169_hw_phy_config` for the chip versions this driver handles.
    pub fn phy_hw_config(&self) {
        match self.ver {
            7..=9 => {
                // rtl8102e_hw_phy_config
                self.phy_set_bits(0x11, 1 << 12);
                self.phy_set_bits(0x19, 1 << 13);
                self.phy_set_bits(0x10, 1 << 15);
                self.batch(R8102E);
            }
            14 => {
                // rtl8401_hw_phy_config
                self.phy_set_bits(0x11, 1 << 12);
                self.phy_modify_paged(0x0002, 0x0f, 0x0000, 0x0003);
            }
            17 => self.phy_write_paged(0x0001, 0x10, 0xf41b), // rtl8168bef
            18 => {
                // rtl8168cp_1
                self.phy_write(0x1d, 0x0f00);
                self.phy_write_paged(0x0002, 0x0c, 0x1ec8);
            }
            19 => {
                // rtl8168c_1
                self.batch(C1);
                self.phy_set_bits(0x14, 1 << 5);
                self.phy_set_bits(0x0d, 1 << 5);
            }
            20 => {
                // rtl8168c_2
                self.batch(C2);
                self.phy_set_bits(0x16, 1 << 0);
                self.phy_set_bits(0x14, 1 << 5);
                self.phy_set_bits(0x0d, 1 << 5);
            }
            21 | 22 => {
                // rtl8168c_3
                self.batch(C3);
                self.phy_set_bits(0x16, 1 << 0);
                self.phy_set_bits(0x14, 1 << 5);
                self.phy_set_bits(0x0d, 1 << 5);
            }
            23 | 24 => {
                // rtl8168cp_2
                self.phy_set_bits(0x14, 1 << 5);
                self.phy_set_bits(0x0d, 1 << 5);
                self.phy_write_paged(0x0001, 0x1d, 0x3d98);
            }
            25 => {
                // rtl8168d_1
                self.batch(D1_INIT_0);
                // Rx error issue: fine tune the switching regulator parameter
                self.phy_write(0x1f, 0x0002);
                self.phy_modify(0x0b, 0x00ef, 0x0010);
                self.phy_modify(0x0c, 0x5d00, 0xa200);
                if self.efuse_read(0x01) == 0xb1 {
                    self.d_1_common();
                } else {
                    self.phy_write_paged(0x0002, 0x05, 0x6662);
                    self.d_phy_param(0x8330, 0xffff, 0x6662);
                }
                // RSET couple improve
                self.phy_write(0x1f, 0x0002);
                self.phy_set_bits(0x0d, 0x0300);
                self.phy_set_bits(0x0f, 0x0010);
                // Fine tune PLL performance
                self.phy_write(0x1f, 0x0002);
                self.phy_modify(0x02, 0x0600, 0x0100);
                self.phy_clear_bits(0x03, 0xe000);
                self.phy_write(0x1f, 0x0000);
                self.d_apply_firmware_cond(0xbf00);
            }
            26 => {
                // rtl8168d_2
                self.batch(D1_INIT_0);
                if self.efuse_read(0x01) == 0xb1 {
                    self.d_1_common();
                } else {
                    self.phy_write_paged(0x0002, 0x05, 0x2642);
                    self.d_phy_param(0x8330, 0xffff, 0x2642);
                }
                // Fine tune PLL performance
                self.phy_write(0x1f, 0x0002);
                self.phy_modify(0x02, 0x0600, 0x0100);
                self.phy_clear_bits(0x03, 0xe000);
                self.phy_write(0x1f, 0x0000);
                // Switching regulator slew rate
                self.phy_modify_paged(0x0002, 0x0f, 0x0000, 0x0017);
                self.d_apply_firmware_cond(0xb300);
            }
            29 | 30 => {
                // rtl8105e
                self.phy_write(0x18, 0x0310); // ALDPS off before the ram code
                pause_us(100_000);
                self.apply_firmware();
                self.phy_write_paged(0x0005, 0x1a, 0x0000);
                self.phy_write_paged(0x0004, 0x1c, 0x0000);
                self.phy_write_paged(0x0001, 0x15, 0x7701);
            }
            32 | 33 => {
                // rtl8168e_1
                self.apply_firmware();
                // Enable delay cap
                self.d_phy_param(0x8b80, 0xffff, 0xc896);
                self.batch(E1);
                // Update PFM & 10M TX idle timer
                self.d_modify_extpage(0x002f, 0x15, 0xffff, 0x1919);
                self.d_modify_extpage(0x00ac, 0x18, 0xffff, 0x0006);
                // DCO enable for 10M idle power
                self.d_modify_extpage(0x0023, 0x17, 0x0000, 0x0006);
                // For impedance matching
                self.phy_modify_paged(0x0002, 0x08, 0x7f00, 0x8000);
                // PHY auto speed down
                self.d_modify_extpage(0x002d, 0x18, 0x0000, 0x0050);
                self.phy_set_bits(0x14, 1 << 15);
                self.d_phy_param(0x8b86, 0x0000, 0x0001);
                self.d_phy_param(0x8b85, 0x2000, 0x0000);
                self.d_modify_extpage(0x0020, 0x15, 0x1100, 0x0000);
                self.phy_write_paged(0x0006, 0x00, 0x5a00);
                self.phy_write_mmd(7, 0x3c, 0x0000); // MDIO_AN_EEE_ADV
            }
            34 => {
                // rtl8168e_2
                self.apply_firmware();
                // Enable delay cap
                self.d_modify_extpage(0x00ac, 0x18, 0xffff, 0x0006);
                // Channel estimation fine tune
                self.phy_write_paged(0x0003, 0x09, 0xa20f);
                // Green setting
                self.d_phy_param(0x8b5b, 0xffff, 0x9222);
                self.d_phy_param(0x8b6d, 0xffff, 0x8000);
                self.d_phy_param(0x8b76, 0xffff, 0x8000);
                // For 4-corner performance improve
                self.phy_write(0x1f, 0x0005);
                self.phy_write(0x05, 0x8b80);
                self.phy_set_bits(0x17, 0x0006);
                self.phy_write(0x1f, 0x0000);
                // PHY auto speed down
                self.d_modify_extpage(0x002d, 0x18, 0x0000, 0x0010);
                self.phy_set_bits(0x14, 1 << 15);
                // Improve 10M EEE waveform
                self.d_phy_param(0x8b86, 0x0000, 0x0001);
                // Improve 2-pair detection performance
                self.d_phy_param(0x8b85, 0x0000, 0x4000);
                self.eee_8168f();
                // Green feature
                self.phy_write(0x1f, 0x0003);
                self.phy_set_bits(0x19, 1 << 0);
                self.phy_set_bits(0x10, 1 << 10);
                self.phy_write(0x1f, 0x0000);
                self.phy_modify_paged(0x0005, 0x01, 0, 1 << 8);
            }
            35 => {
                // rtl8168f_1
                self.apply_firmware();
                // Channel estimation fine tune
                self.phy_write_paged(0x0003, 0x09, 0xa20f);
                // Modify green table for giga & fnet
                self.d_phy_param(0x8b55, 0xffff, 0x0000);
                self.d_phy_param(0x8b5e, 0xffff, 0x0000);
                self.d_phy_param(0x8b67, 0xffff, 0x0000);
                self.d_phy_param(0x8b70, 0xffff, 0x0000);
                self.d_modify_extpage(0x0078, 0x17, 0xffff, 0x0000);
                self.d_modify_extpage(0x0078, 0x19, 0xffff, 0x00fb);
                // Modify green table for 10M
                self.d_phy_param(0x8b79, 0xffff, 0xaa00);
                // Disable hi-impedance detection (RTCT)
                self.phy_write_paged(0x0003, 0x01, 0x328a);
                self.f_common();
                // Improve 2-pair detection performance
                self.d_phy_param(0x8b85, 0x0000, 0x4000);
            }
            36 => {
                // rtl8168f_2
                self.apply_firmware();
                self.f_common();
            }
            37 => {
                // rtl8402
                self.phy_write(0x18, 0x0310); // ALDPS off before the firmware
                pause_us(20_000);
                self.apply_firmware();
                // EEE setting
                self.phy_write(0x1f, 0x0004);
                self.phy_write(0x10, 0x401f);
                self.phy_write(0x19, 0x7030);
                self.phy_write(0x1f, 0x0000);
            }
            38 => {
                // rtl8411
                self.apply_firmware();
                self.f_common();
                // Improve 2-pair detection performance
                self.d_phy_param(0x8b85, 0x0000, 0x4000);
                // Channel estimation fine tune
                self.phy_write_paged(0x0003, 0x09, 0xa20f);
                // Modify green table for giga & fnet
                self.d_phy_param(0x8b55, 0xffff, 0x0000);
                self.d_phy_param(0x8b5e, 0xffff, 0x0000);
                self.d_phy_param(0x8b67, 0xffff, 0x0000);
                self.d_phy_param(0x8b70, 0xffff, 0x0000);
                self.d_modify_extpage(0x0078, 0x17, 0xffff, 0x0000);
                self.d_modify_extpage(0x0078, 0x19, 0xffff, 0x00aa);
                // Modify green table for 10M
                self.d_phy_param(0x8b79, 0xffff, 0xaa00);
                // Disable hi-impedance detection (RTCT)
                self.phy_write_paged(0x0003, 0x01, 0x328a);
                // Modify green table for giga
                self.d_phy_param(0x8b54, 0x0800, 0x0000);
                self.d_phy_param(0x8b5d, 0x0800, 0x0000);
                self.d_phy_param(0x8a7c, 0x0100, 0x0000);
                self.d_phy_param(0x8a7f, 0x0000, 0x0100);
                self.d_phy_param(0x8a82, 0x0100, 0x0000);
                self.d_phy_param(0x8a85, 0x0100, 0x0000);
                self.d_phy_param(0x8a88, 0x0100, 0x0000);
                // uc same-seed solution
                self.d_phy_param(0x8b85, 0x0000, 0x8000);
                // Green feature
                self.phy_write(0x1f, 0x0003);
                self.phy_clear_bits(0x19, 1 << 0);
                self.phy_clear_bits(0x10, 1 << 10);
                self.phy_write(0x1f, 0x0000);
            }
            39 => {
                // rtl8106e
                self.phy_write(0x18, 0x0310); // ALDPS off before the ram code
                pause_us(100_000);
                self.apply_firmware();
                self.batch(R8106E);
            }
            40 => {
                // rtl8168g_1
                self.apply_firmware();
                let ret = self.phy_read_paged(0x0a46, 0x10);
                if ret & (1 << 8) != 0 {
                    self.phy_modify_paged(0x0bcc, 0x12, 1 << 15, 0);
                } else {
                    self.phy_modify_paged(0x0bcc, 0x12, 0, 1 << 15);
                }
                let ret = self.phy_read_paged(0x0a46, 0x13);
                if ret & (1 << 8) != 0 {
                    self.phy_modify_paged(0x0c41, 0x15, 0, 1 << 1);
                } else {
                    self.phy_modify_paged(0x0c41, 0x15, 1 << 1, 0);
                }
                // Enable PHY auto speed down
                self.phy_modify_paged(0x0a44, 0x11, 0, (1 << 3) | (1 << 2));
                self.g_adjust_10m_aldps();
                // EEE auto-fallback function
                self.phy_modify_paged(0x0a4b, 0x11, 0, 1 << 2);
                // Enable UC LPF tune function
                self.g_phy_param(0x8012, 0x0000, 0x8000);
                self.phy_modify_paged(0x0c42, 0x11, 1 << 13, 1 << 14);
                // Improve SWR efficiency
                self.phy_write(0x1f, 0x0bcd);
                self.phy_write(0x14, 0x5065);
                self.phy_write(0x14, 0xd065);
                self.phy_write(0x1f, 0x0bc8);
                self.phy_write(0x11, 0x5655);
                self.phy_write(0x1f, 0x0bcd);
                self.phy_write(0x14, 0x1065);
                self.phy_write(0x14, 0x9065);
                self.phy_write(0x14, 0x1065);
                self.phy_write(0x1f, 0x0000);
                self.g_disable_aldps();
                self.eee_8168g();
            }
            42..=44 => {
                // rtl8168g_2
                self.apply_firmware();
                self.eee_8168g();
            }
            46 | 48 => {
                // rtl8168h_2
                self.apply_firmware();
                // CHIN EST parameter update
                self.g_phy_param(0x808a, 0x003f, 0x000a);
                // enable R-tune & PGA-retune function
                self.g_phy_param(0x0811, 0x0000, 0x0800);
                self.phy_modify_paged(0x0a42, 0x16, 0x0000, 0x0002);
                self.g_enable_gphy_10m();
                let ioffset = self.adc_bias_ioffset();
                if ioffset != 0xffff {
                    self.phy_write_paged(0x0bcf, 0x16, ioffset);
                }
                // Modify rlen (TX LPF corner frequency) level
                let mut data = self.phy_read_paged(0x0bcd, 0x16) & 0x000f;
                let mut rlen = 0u16;
                if data > 3 {
                    rlen = data - 3;
                }
                data = rlen | (rlen << 4) | (rlen << 8) | (rlen << 12);
                self.phy_write_paged(0x0bcd, 0x17, data);
                // disable phy pfm mode
                self.phy_modify_paged(0x0a44, 0x11, 1 << 7, 0);
                // disable 10m pll off
                self.phy_modify_paged(0x0a43, 0x10, 1 << 0, 0);
                self.g_disable_aldps();
                self.eee_8168g();
            }
            _ => {}
        }
    }
}
