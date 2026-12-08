//! RV32IM interpreter: runs a flat binary loaded at 0x80000000 (12 MiB RAM), ecall 93 = exit(a0), ecall 1 = mark(a0).
//! Counts instructions by class and prints per-mark deltas.  Unknown opcodes abort.  No timing model beyond class counts.
use std::env;
use std::fs;

const BASE: u32 = 0x8000_0000;
const SIZE: usize = 12 << 20;

#[derive(Default, Clone, Copy)]
struct Cnt {
    total: u64,
    load: u64,
    store: u64,
    br: u64,
    br_taken: u64,
    jump: u64,
    mul: u64,
    div: u64,
}

impl Cnt {
    fn sub(&self, o: &Cnt) -> Cnt {
        Cnt { total: self.total - o.total, load: self.load - o.load, store: self.store - o.store, br: self.br - o.br, br_taken: self.br_taken - o.br_taken, jump: self.jump - o.jump, mul: self.mul - o.mul, div: self.div - o.div }
    }
    /// crude in-order model: 1 cycle/instr, +1 per taken branch / jump, +1 per load (load-use), +4 per mul-class and +20 per div
    fn cycles_model(&self) -> u64 {
        self.total + self.br_taken + self.jump + self.load + 3 * self.mul + 20 * self.div
    }
}


fn enc_i(op: u32, rd: u32, f3: u32, rs1: u32, imm: i32) -> u32 {
    ((imm as u32 & 0xFFF) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn enc_s(f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let i = imm as u32;
    ((i >> 5 & 0x7F) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((i & 31) << 7) | 0x23
}
fn enc_b(f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let i = imm as u32;
    ((i >> 12 & 1) << 31) | ((i >> 5 & 0x3F) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((i >> 1 & 15) << 8) | ((i >> 11 & 1) << 7) | 0x63
}
fn enc_j(rd: u32, imm: i32) -> u32 {
    let i = imm as u32;
    ((i >> 20 & 1) << 31) | ((i >> 1 & 0x3FF) << 21) | ((i >> 11 & 1) << 20) | ((i >> 12 & 0xFF) << 12) | (rd << 7) | 0x6f
}
fn enc_r(f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x33
}
fn sext(v: u32, bits: u32) -> i32 {
    ((v << (32 - bits)) as i32) >> (32 - bits)
}
/// Expand a 16-bit RV32C instruction to its 32-bit equivalent (RV32IMC subset incl. all of C that rustc emits).
fn expand(h: u32) -> u32 {
    let b = |hi: u32, lo: u32| (h >> lo) & ((1 << (hi - lo + 1)) - 1);
    let (rdp, rs1p) = (8 + b(4, 2), 8 + b(9, 7));
    let (rd, rs2) = (b(11, 7), b(6, 2));
    match (h & 3, h >> 13) {
        (0, 0) => {
            let imm = (b(12, 11) << 4) | (b(10, 7) << 6) | (b(6, 6) << 2) | (b(5, 5) << 3);
            enc_i(0x13, rdp, 0, 2, imm as i32)
        }
        (0, 2) => enc_i(0x03, rdp, 2, rs1p, ((b(12, 10) << 3) | (b(6, 6) << 2) | (b(5, 5) << 6)) as i32),
        (0, 6) => enc_s(2, rs1p, rdp, ((b(12, 10) << 3) | (b(6, 6) << 2) | (b(5, 5) << 6)) as i32),
        (1, 0) => enc_i(0x13, rd, 0, rd, sext((b(12, 12) << 5) | rs2, 6)),
        (1, 1) | (1, 5) => {
            let i = (b(12, 12) << 11) | (b(11, 11) << 4) | (b(10, 9) << 8) | (b(8, 8) << 10) | (b(7, 7) << 6) | (b(6, 6) << 7) | (b(5, 3) << 1) | (b(2, 2) << 5);
            enc_j(if h >> 13 == 1 { 1 } else { 0 }, sext(i, 12))
        }
        (1, 2) => enc_i(0x13, rd, 0, 0, sext((b(12, 12) << 5) | rs2, 6)),
        (1, 3) => {
            if rd == 2 {
                let i = (b(12, 12) << 9) | (b(6, 6) << 4) | (b(5, 5) << 6) | (b(4, 3) << 7) | (b(2, 2) << 5);
                enc_i(0x13, 2, 0, 2, sext(i, 10))
            } else {
                (((sext((b(12, 12) << 5) | rs2, 6) as u32) << 12) & 0xFFFF_F000) | (rd << 7) | 0x37
            }
        }
        (1, 4) => {
            let sh = (b(12, 12) << 5) | rs2;
            match b(11, 10) {
                0 => enc_i(0x13, rs1p, 5, rs1p, sh as i32),
                1 => enc_i(0x13, rs1p, 5, rs1p, (sh | 0x400) as i32),
                2 => enc_i(0x13, rs1p, 7, rs1p, sext(sh, 6)),
                _ => {
                    let r2 = rdp;
                    match b(6, 5) {
                        0 => enc_r(0x20, r2, rs1p, 0, rs1p),
                        1 => enc_r(0, r2, rs1p, 4, rs1p),
                        2 => enc_r(0, r2, rs1p, 6, rs1p),
                        _ => enc_r(0, r2, rs1p, 7, rs1p),
                    }
                }
            }
        }
        (1, 6) | (1, 7) => {
            let i = (b(12, 12) << 8) | (b(11, 10) << 3) | (b(6, 5) << 6) | (b(4, 3) << 1) | (b(2, 2) << 5);
            enc_b(if h >> 13 == 6 { 0 } else { 1 }, rs1p, 0, sext(i, 9))
        }
        (2, 0) => enc_i(0x13, rd, 1, rd, ((b(12, 12) << 5) | rs2) as i32),
        (2, 2) => enc_i(0x03, rd, 2, 2, ((b(12, 12) << 5) | (b(6, 4) << 2) | (b(3, 2) << 6)) as i32),
        (2, 4) => {
            if b(12, 12) == 0 {
                if rs2 == 0 { enc_i(0x67, 0, 0, rd, 0) } else { enc_r(0, rs2, 0, 0, rd) }
            } else if rs2 == 0 {
                if rd == 0 { 0x0010_0073 } else { enc_i(0x67, 1, 0, rd, 0) }
            } else {
                enc_r(0, rs2, rd, 0, rd)
            }
        }
        (2, 6) => enc_s(2, 2, rs2, ((b(12, 9) << 2) | (b(8, 7) << 6)) as i32),
        _ => panic!("unsupported compressed instruction {h:#06x}"),
    }
}

fn main() {
    let a: Vec<String> = env::args().collect();
    let bin = fs::read(&a[1]).expect("binary");
    let mut mem = vec![0u8; SIZE];
    // ELF32 little-endian: load PT_LOAD segments; otherwise treat the file as a flat binary at BASE
    if bin.starts_with(b"\x7fELF") {
        let u16_ = |o: usize| u16::from_le_bytes([bin[o], bin[o + 1]]) as usize;
        let u32_ = |o: usize| u32::from_le_bytes([bin[o], bin[o + 1], bin[o + 2], bin[o + 3]]) as usize;
        let (phoff, phentsize, phnum) = (u32_(0x1C), u16_(0x2A), u16_(0x2C));
        for i in 0..phnum {
            let h = phoff + i * phentsize;
            if u32_(h) != 1 {
                continue;
            }
            let (off, vaddr, filesz) = (u32_(h + 4), u32_(h + 8), u32_(h + 16));
            let dst = vaddr - BASE as usize;
            mem[dst..dst + filesz].copy_from_slice(&bin[off..off + filesz]);
        }
    } else {
        mem[..bin.len()].copy_from_slice(&bin);
    }
    // symbol table for a per-function instruction profile
    let mut fidx: Vec<u16> = vec![0; SIZE / 2];
    let mut fnames: Vec<String> = vec!["?".into()];
    if bin.starts_with(b"\x7fELF") {
        let u16_ = |o: usize| u16::from_le_bytes([bin[o], bin[o + 1]]) as usize;
        let u32_ = |o: usize| u32::from_le_bytes([bin[o], bin[o + 1], bin[o + 2], bin[o + 3]]) as usize;
        let (shoff, shentsize, shnum) = (u32_(0x20), u16_(0x2E), u16_(0x30));
        for i in 0..shnum {
            let h = shoff + i * shentsize;
            if u32_(h + 4) != 2 {
                continue;
            }
            let (off, size, link) = (u32_(h + 16), u32_(h + 20), u32_(h + 24));
            let sh = shoff + link * shentsize;
            let stroff = u32_(sh + 16);
            let mut syms = vec![];
            for k in 0..size / 16 {
                let e = off + k * 16;
                let (name, value, sz, info) = (u32_(e), u32_(e + 4), u32_(e + 8), bin[e + 12]);
                if info & 15 == 2 && sz > 0 && value >= BASE as usize {
                    let mut n = String::new();
                    let mut p = stroff + name;
                    while bin[p] != 0 {
                        n.push(bin[p] as char);
                        p += 1;
                    }
                    syms.push((value, sz, n));
                }
            }
            for (v, sz, n) in syms {
                if fnames.len() >= 65000 {
                    break;
                }
                let id = fnames.len() as u16;
                let short = match n.rfind("17h") { Some(p) if n.ends_with('E') => n[..p].to_string(), _ => n };
                fnames.push(short);
                for a in (v..v + sz).step_by(2) {
                    fidx[(a - BASE as usize) / 2] = id;
                }
            }
        }
    }
    let mut fcount = vec![0u64; fnames.len()];
    let mut x = [0u32; 32];
    let mut pc = BASE;
    x[2] = BASE + SIZE as u32;
    let mut c = Cnt::default();
    let mut last = Cnt::default();
    let mut marks: Vec<(u32, Cnt)> = vec![];
    let rd = |m: &Vec<u8>, a: u32, n: usize| -> u32 {
        let o = a.wrapping_sub(BASE) as usize;
        assert!(o + n <= SIZE, "load fault {a:#x}");
        let mut v = 0u32;
        for i in 0..n {
            v |= (m[o + i] as u32) << (8 * i);
        }
        v
    };
    loop {
        let raw = rd(&mem, pc, 4);
        let (ins, ilen) = if raw & 3 == 3 { (raw, 4) } else { (expand(raw & 0xFFFF), 2) };
        c.total += 1;
        fcount[fidx[((pc - BASE) / 2) as usize] as usize] += 1;
        let (op, rd_, f3, rs1, rs2, f7) = (ins & 0x7f, ((ins >> 7) & 31) as usize, (ins >> 12) & 7, ((ins >> 15) & 31) as usize, ((ins >> 20) & 31) as usize, ins >> 25);
        let (a1, a2) = (x[rs1], x[rs2]);
        let imm_i = (ins as i32) >> 20;
        let mut npc = pc.wrapping_add(ilen);
        let mut wr: Option<u32> = None;
        match op {
            0x37 => wr = Some(ins & 0xFFFF_F000),
            0x17 => wr = Some(pc.wrapping_add(ins & 0xFFFF_F000)),
            0x6f => {
                let imm = (((ins as i32) >> 31) << 20) as u32 | (ins & 0xFF000) | ((ins >> 9) & 0x800) | ((ins >> 20) & 0x7FE);
                wr = Some(npc);
                npc = pc.wrapping_add(imm);
                c.jump += 1;
            }
            0x67 => {
                wr = Some(npc);
                npc = a1.wrapping_add(imm_i as u32) & !1;
                c.jump += 1;
            }
            0x63 => {
                let imm = (((ins as i32) >> 31) << 12) as u32 | ((ins << 4) & 0x800) | ((ins >> 20) & 0x7E0) | ((ins >> 7) & 0x1E);
                let t = match f3 {
                    0 => a1 == a2,
                    1 => a1 != a2,
                    4 => (a1 as i32) < (a2 as i32),
                    5 => (a1 as i32) >= (a2 as i32),
                    6 => a1 < a2,
                    7 => a1 >= a2,
                    _ => panic!("bad branch"),
                };
                c.br += 1;
                if t {
                    c.br_taken += 1;
                    npc = pc.wrapping_add(imm);
                }
            }
            0x03 => {
                let ad = a1.wrapping_add(imm_i as u32);
                c.load += 1;
                wr = Some(match f3 {
                    0 => rd(&mem, ad, 1) as i8 as i32 as u32,
                    1 => rd(&mem, ad, 2) as i16 as i32 as u32,
                    2 => rd(&mem, ad, 4),
                    4 => rd(&mem, ad, 1),
                    5 => rd(&mem, ad, 2),
                    _ => panic!("bad load"),
                });
            }
            0x23 => {
                let imm = ((((ins as i32) >> 25) << 5) as u32) | ((ins >> 7) & 31);
                let ad = a1.wrapping_add(imm);
                let n = 1usize << f3;
                let o = ad.wrapping_sub(BASE) as usize;
                assert!(f3 <= 2 && o + n <= SIZE, "store fault {ad:#x}");
                for i in 0..n {
                    mem[o + i] = (a2 >> (8 * i)) as u8;
                }
                c.store += 1;
            }
            0x13 => {
                let sh = (ins >> 20) & 31;
                wr = Some(match f3 {
                    0 => a1.wrapping_add(imm_i as u32),
                    1 => a1 << sh,
                    2 => ((a1 as i32) < imm_i) as u32,
                    3 => (a1 < imm_i as u32) as u32,
                    4 => a1 ^ imm_i as u32,
                    5 => if f7 & 0x20 != 0 { ((a1 as i32) >> sh) as u32 } else { a1 >> sh },
                    6 => a1 | imm_i as u32,
                    _ => a1 & imm_i as u32,
                });
            }
            0x33 => {
                wr = Some(if f7 == 1 {
                    match f3 {
                        0 => { c.mul += 1; a1.wrapping_mul(a2) }
                        1 => { c.mul += 1; (((a1 as i32 as i64) * (a2 as i32 as i64)) >> 32) as u32 }
                        2 => { c.mul += 1; (((a1 as i32 as i64) * (a2 as u64 as i64)) >> 32) as u32 }
                        3 => { c.mul += 1; (((a1 as u64) * (a2 as u64)) >> 32) as u32 }
                        4 => { c.div += 1; if a2 == 0 { u32::MAX } else { (a1 as i32).wrapping_div(a2 as i32) as u32 } }
                        5 => { c.div += 1; if a2 == 0 { u32::MAX } else { a1 / a2 } }
                        6 => { c.div += 1; if a2 == 0 { a1 } else { (a1 as i32).wrapping_rem(a2 as i32) as u32 } }
                        _ => { c.div += 1; if a2 == 0 { a1 } else { a1 % a2 } }
                    }
                } else {
                    match (f3, f7) {
                        (0, 0) => a1.wrapping_add(a2),
                        (0, 0x20) => a1.wrapping_sub(a2),
                        (1, _) => a1 << (a2 & 31),
                        (2, _) => ((a1 as i32) < (a2 as i32)) as u32,
                        (3, _) => (a1 < a2) as u32,
                        (4, _) => a1 ^ a2,
                        (5, 0) => a1 >> (a2 & 31),
                        (5, _) => ((a1 as i32) >> (a2 & 31)) as u32,
                        (6, _) => a1 | a2,
                        _ => a1 & a2,
                    }
                });
            }
            0x0f => {}
            0x73 => match x[17] {
                93 => {
                    println!("exit code {}", x[10]);
                    break;
                }
                1 => marks.push((x[10], c)),
                n => panic!("ecall {n}"),
            },
            _ => panic!("illegal instruction {ins:#010x} at {pc:#x}"),
        }
        if let Some(v) = wr {
            if rd_ != 0 {
                x[rd_] = v;
            }
        }
        pc = npc;
        let _ = &mut last;
    }
    println!("total instructions: {}  (loads {} stores {} branches {} taken {} jumps {} mul {} div {})", c.total, c.load, c.store, c.br, c.br_taken, c.jump, c.mul, c.div);
    let mut prev = Cnt::default();
    let mut deltas = vec![];
    for (id, m) in &marks {
        if *id == 0xFFFF {
            println!("DECODE ERROR marker");
        }
        if *id != 0 {
            deltas.push((*id, m.sub(&prev)));
        }
        prev = *m;
    }
    for (id, d) in deltas.iter().take(3) {
        println!("unit {id}: {} instr, model cycles {} (loads {} br_taken {} mul {} div {})", d.total, d.cycles_model(), d.load, d.br_taken, d.mul, d.div);
    }
    if deltas.len() > 1 {
        // steady state: all but the first unit
        let n = (deltas.len() - 1) as u64;
        let tot = deltas[1..].iter().fold(Cnt::default(), |a, (_, d)| Cnt { total: a.total + d.total, load: a.load + d.load, store: a.store + d.store, br: a.br + d.br, br_taken: a.br_taken + d.br_taken, jump: a.jump + d.jump, mul: a.mul + d.mul, div: a.div + d.div });
        println!("units 2..{}: avg {} instr, avg model cycles {}", deltas.len(), tot.total / n, tot.cycles_model() / n);
    }
    println!("units total: {}", deltas.len());
    let mut order: Vec<usize> = (0..fcount.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(fcount[i]));
    println!("top functions by executed instructions:");
    for &i in order.iter().take(14) {
        println!("  {:5.1}%  {}", fcount[i] as f64 * 100.0 / c.total as f64, fnames[i]);
    }
}
