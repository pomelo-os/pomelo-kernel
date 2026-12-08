// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Encoders: the pulse/space list (microseconds, first element a pulse, a trailing space left out) of one frame, for a transmitter.

use alloc::vec::Vec;

const NEC_UNIT: u32 = 560;
const SONY_UNIT: u32 = 600;
pub(crate) const RC5_UNIT: u32 = 889;
pub(crate) const RC6_UNIT: u32 = 444;

/// NEC frame of four bytes in the order sent (each LSB first): leader 9000/4500, 32 bits, final pulse.
pub fn nec_bytes(b: [u8; 4]) -> Vec<u32> {
    let mut v = Vec::with_capacity(67);
    v.push(9000);
    v.push(4500);
    for byte in b {
        for i in 0..8 {
            v.push(NEC_UNIT);
            v.push(if byte >> i & 1 != 0 { 3 * NEC_UNIT } else { NEC_UNIT });
        }
    }
    v.push(NEC_UNIT);
    v
}

/// Standard NEC: address, ~address, command, ~command.
pub fn nec(address: u8, command: u8) -> Vec<u32> {
    nec_bytes([address, !address, command, !command])
}

/// Extended NEC: 16 bit address (high byte sent first), command, ~command.
pub fn nec_ext(address: u16, command: u8) -> Vec<u32> {
    nec_bytes([(address >> 8) as u8, address as u8, command, !command])
}

/// NEC framing with 32 free bits (first byte in the top bits).
pub fn nec32(word: u32) -> Vec<u32> {
    nec_bytes(word.to_be_bytes())
}

/// The NEC repeat code: 9000 pulse, 2250 space, 560 pulse.
pub fn nec_repeat() -> Vec<u32> {
    alloc::vec![9000, 2250, NEC_UNIT]
}

/// Sony SIRC with `bits` = 12, 15 or 20: 7 command bits, then the address (5, 8 or 13 bits), LSB first.  None for other lengths.
pub fn sony(bits: u32, address: u32, command: u32) -> Option<Vec<u32>> {
    if !matches!(bits, 12 | 15 | 20) || command > 0x7f || address >= 1 << (bits - 7) {
        return None;
    }
    let word = command | address << 7;
    let mut v = Vec::with_capacity(2 + 2 * bits as usize);
    v.push(4 * SONY_UNIT);
    v.push(SONY_UNIT);
    for i in 0..bits {
        v.push(if word >> i & 1 != 0 { 2 * SONY_UNIT } else { SONY_UNIT });
        v.push(SONY_UNIT);
    }
    v.pop();
    Some(v)
}

/// Run-length encode half-bit levels (true = pulse) of `unit` microseconds; leading and trailing spaces dropped.
fn levels_to_durations(levels: &[bool], unit: u32) -> Vec<u32> {
    let mut v: Vec<u32> = Vec::new();
    let mut start = 0;
    while start < levels.len() && !levels[start] {
        start += 1;
    }
    let mut end = levels.len();
    while end > start && !levels[end - 1] {
        end -= 1;
    }
    let mut i = start;
    while i < end {
        let mut j = i;
        while j < end && levels[j] == levels[i] {
            j += 1;
        }
        v.push((j - i) as u32 * unit);
        i = j;
    }
    v
}

fn push_bits(bits: &mut Vec<bool>, value: u32, n: u32) {
    for i in (0..n).rev() {
        bits.push(value >> i & 1 != 0);
    }
}

/// RC-5: start bit, field bit (inverted command bit 6: extended RC-5 for commands 64..127), toggle, 5 bit address, 6 bit command, MSB first.
/// Logic 1 is space then pulse.  None when the address or command is out of range.
pub fn rc5(address: u8, command: u8, toggle: bool) -> Option<Vec<u32>> {
    if address > 31 || command > 127 {
        return None;
    }
    let mut bits = Vec::with_capacity(14);
    bits.push(true);
    bits.push(command & 0x40 == 0);
    bits.push(toggle);
    push_bits(&mut bits, address as u32, 5);
    push_bits(&mut bits, command as u32 & 0x3f, 6);
    let mut levels = Vec::with_capacity(28);
    for b in bits {
        levels.push(!b);
        levels.push(b);
    }
    Some(levels_to_durations(&levels, RC5_UNIT))
}

/// RC-6 mode 0: leader 2666/889, start bit 1, mode 000, toggle (double width), 8 bit address, 8 bit command, MSB first.
/// Logic 1 is pulse then space.
pub fn rc6_mode0(address: u8, command: u8, toggle: bool) -> Vec<u32> {
    let mut bits = Vec::with_capacity(20);
    bits.push(true);
    push_bits(&mut bits, 0, 3);
    let mut levels = Vec::with_capacity(44);
    for b in bits {
        levels.push(b);
        levels.push(!b);
    }
    for _ in 0..2 {
        levels.push(toggle);
    }
    for _ in 0..2 {
        levels.push(!toggle);
    }
    let mut data = Vec::with_capacity(16);
    push_bits(&mut data, address as u32, 8);
    push_bits(&mut data, command as u32, 8);
    for b in data {
        levels.push(b);
        levels.push(!b);
    }
    let mut v = alloc::vec![2666, 889];
    v.extend(levels_to_durations(&levels, RC6_UNIT));
    v
}
