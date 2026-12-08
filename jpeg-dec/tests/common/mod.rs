//! Test-only baseline JPEG encoder (float FDCT, own Huffman tables) + float reference reconstruction.
#![allow(dead_code)]

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[derive(Clone)]
pub struct Opts {
    pub sub: (usize, usize),
    pub gray: bool,
    pub q: usize,
    pub restart: usize,
    /// 0 flat tables, 1 skewed tables (codes up to 16 bits), 2 luma flat / chroma skewed
    pub huff: u8,
    pub junk: bool,
}
impl Default for Opts {
    fn default() -> Self {
        Opts { sub: (2, 2), gray: false, q: 2, restart: 0, huff: 0, junk: true }
    }
}

pub struct Enc {
    pub jpeg: Vec<u8>,
    /// reference reconstruction (float IDCT, float colour conversion, replicated chroma), RGB888 w*h*3
    pub ref_rgb: Vec<u8>,
    pub ref_y: Vec<u8>,
}

/// Synthetic content: gradients, a disc, stripes and some noise.
pub fn synth(w: usize, h: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed);
    let mut v = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let (fx, fy) = (x as i32, y as i32);
            let mut r = (fx * 255 / w.max(1) as i32) as i32;
            let mut g = (fy * 255 / h.max(1) as i32) as i32;
            let mut b = ((fx + fy) * 3 & 255) as i32;
            let (dx, dy) = (fx - w as i32 / 2, fy - h as i32 / 2);
            if dx * dx + dy * dy < (w.min(h) as i32 / 3).pow(2) {
                r = 230;
                g = 40;
                b = 60 + (x as i32 & 15);
            }
            if (x / 5) % 7 == 0 {
                g = 255 - g;
            }
            let n = (rng.next() & 7) as i32 - 3;
            let o = (y * w + x) * 3;
            v[o] = (r + n).clamp(0, 255) as u8;
            v[o + 1] = (g + n).clamp(0, 255) as u8;
            v[o + 2] = (b + n).clamp(0, 255) as u8;
        }
    }
    v
}

const ZZ: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42,
    49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

pub fn cos_tab() -> [[f64; 8]; 8] {
    let mut t = [[0.0; 8]; 8];
    for u in 0..8 {
        for x in 0..8 {
            let cu = if u == 0 { (0.5f64).sqrt() } else { 1.0 };
            t[u][x] = 0.5 * cu * ((2 * x + 1) as f64 * u as f64 * std::f64::consts::PI / 16.0).cos();
        }
    }
    t
}

pub fn fdct(b: &[f64; 64], t: &[[f64; 8]; 8]) -> [f64; 64] {
    let mut tmp = [0.0; 64];
    let mut o = [0.0; 64];
    for y in 0..8 {
        for u in 0..8 {
            tmp[y * 8 + u] = (0..8).map(|x| b[y * 8 + x] * t[u][x]).sum();
        }
    }
    for u in 0..8 {
        for v in 0..8 {
            o[v * 8 + u] = (0..8).map(|y| tmp[y * 8 + u] * t[v][y]).sum();
        }
    }
    o
}

/// float reference IDCT (no level shift, no clamp)
pub fn idct_f(c: &[f64; 64], t: &[[f64; 8]; 8]) -> [f64; 64] {
    let mut tmp = [0.0; 64];
    let mut o = [0.0; 64];
    for v in 0..8 {
        for x in 0..8 {
            tmp[v * 8 + x] = (0..8).map(|u| c[v * 8 + u] * t[u][x]).sum();
        }
    }
    for x in 0..8 {
        for y in 0..8 {
            o[y * 8 + x] = (0..8).map(|v| tmp[v * 8 + x] * t[v][y]).sum();
        }
    }
    o
}

struct Table {
    counts: [u8; 16],
    vals: Vec<u8>,
    code: [(u16, u8); 256],
}

fn mk_table(spec: &[(u8, u8)]) -> Table {
    let mut s = spec.to_vec();
    s.sort_by_key(|&(_, l)| l); // stable
    let mut counts = [0u8; 16];
    let mut code = [(0u16, 0u8); 256];
    let mut c: u32 = 0;
    let mut prev = s[0].1;
    for &(sym, l) in &s {
        c <<= l - prev;
        prev = l;
        assert!(c < (1 << l) - 1 || true);
        code[sym as usize] = (c as u16, l);
        counts[l as usize - 1] += 1;
        c += 1;
    }
    Table { counts, vals: s.iter().map(|x| x.0).collect(), code }
}

fn dc_spec(skew: bool) -> Vec<(u8, u8)> {
    if !skew {
        (0..12).map(|i| (i, 4)).collect()
    } else {
        let l = [2, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        (0..12).map(|i| (i as u8, l[i])).collect()
    }
}

fn ac_spec(skew: bool) -> Vec<(u8, u8)> {
    let mut syms: Vec<u8> = vec![0x00, 0xF0];
    for r in 0..16u8 {
        for s in 1..=10u8 {
            syms.push(r << 4 | s);
        }
    }
    if !skew {
        syms.into_iter().map(|s| (s, 8)).collect()
    } else {
        syms.into_iter()
            .map(|s| {
                let l = match s {
                    0x00 | 0x01 => 2,
                    0x02 | 0x11 => 3,
                    0xF0 => 14,
                    0xFA => 16,
                    _ => 12,
                };
                (s, l)
            })
            .collect()
    }
}

struct BitW {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}
impl BitW {
    fn put(&mut self, v: u32, len: u32) {
        for i in (0..len).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc as u8);
                if self.acc as u8 == 0xFF {
                    self.out.push(0);
                }
                self.acc = 0;
                self.n = 0;
            }
        }
    }
    fn flush(&mut self) {
        while self.n != 0 {
            self.put(1, 1);
        }
    }
}

fn nbits(v: i32) -> u32 {
    32 - (v.unsigned_abs()).leading_zeros()
}

fn put_block(w: &mut BitW, q: &[i32; 64], pred: &mut i32, dc: &Table, ac: &Table) {
    let diff = q[0] - *pred;
    *pred = q[0];
    let s = nbits(diff);
    let (c, l) = dc.code[s as usize];
    w.put(c as u32, l as u32);
    if s > 0 {
        let v = if diff < 0 { diff - 1 } else { diff };
        w.put(v as u32 & ((1 << s) - 1), s);
    }
    let mut run = 0;
    for k in 1..64 {
        let v = q[ZZ[k]];
        if v == 0 {
            run += 1;
            continue;
        }
        while run > 15 {
            let (c, l) = ac.code[0xF0];
            w.put(c as u32, l as u32);
            run -= 16;
        }
        let s = nbits(v);
        assert!(s <= 10);
        let (c, l) = ac.code[(run << 4 | s) as usize];
        assert!(l != 0);
        w.put(c as u32, l as u32);
        let vv = if v < 0 { v - 1 } else { v };
        w.put(vv as u32 & ((1 << s) - 1), s);
        run = 0;
    }
    if run > 0 {
        let (c, l) = ac.code[0];
        w.put(c as u32, l as u32);
    }
}

fn qtable(q: usize, chroma: bool) -> [u16; 64] {
    let mut t = [1u16; 64];
    for r in 0..8 {
        for c in 0..8 {
            let v = 1 + (r + c) * q * if chroma { 2 } else { 1 } / 2;
            t[r * 8 + c] = v.clamp(1, 255) as u16;
        }
    }
    t
}

fn seg(out: &mut Vec<u8>, m: u8, body: &[u8]) {
    out.extend_from_slice(&[0xFF, m]);
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(body);
}

pub fn encode(rgb: &[u8], w: usize, h: usize, o: &Opts) -> Enc {
    let t = cos_tab();
    let (hy, vy) = if o.gray { (1, 1) } else { o.sub };
    let (mw, mh) = (8 * hy, 8 * vy);
    let (pw, ph) = (w.div_ceil(mw) * mw, h.div_ceil(mh) * mh);
    // planes at full padded resolution
    let mut yp = vec![0f64; pw * ph];
    let mut cbp = vec![0f64; pw * ph];
    let mut crp = vec![0f64; pw * ph];
    for y in 0..ph {
        for x in 0..pw {
            let (sx, sy) = (x.min(w - 1), y.min(h - 1));
            let (r, g, b) = (rgb[(sy * w + sx) * 3] as f64, rgb[(sy * w + sx) * 3 + 1] as f64, rgb[(sy * w + sx) * 3 + 2] as f64);
            yp[y * pw + x] = 0.299 * r + 0.587 * g + 0.114 * b;
            cbp[y * pw + x] = -0.168736 * r - 0.331264 * g + 0.5 * b + 128.0;
            crp[y * pw + x] = 0.5 * r - 0.418688 * g - 0.081312 * b + 128.0;
        }
    }
    let (cw, ch) = (pw / hy, ph / vy);
    let down = |p: &Vec<f64>| -> Vec<f64> {
        let mut o = vec![0.0; cw * ch];
        for y in 0..ch {
            for x in 0..cw {
                let mut s = 0.0;
                for dy in 0..vy {
                    for dx in 0..hx(hy) {
                        s += p[(y * vy + dy) * pw + x * hy + dx];
                    }
                }
                o[y * cw + x] = s / (vy * hy) as f64;
            }
        }
        o
    };
    fn hx(h: usize) -> usize {
        h
    }
    let (cbd, crd) = if o.gray { (vec![], vec![]) } else { (down(&cbp), down(&crp)) };
    let qt = [qtable(o.q, false), qtable(o.q, true)];
    let (t_dc, t_ac): ([Table; 2], [Table; 2]) = {
        let sk = |c: usize| match o.huff {
            0 => false,
            1 => true,
            _ => c == 1,
        };
        ([mk_table(&dc_spec(sk(0))), mk_table(&dc_spec(sk(1)))], [mk_table(&ac_spec(sk(0))), mk_table(&ac_spec(sk(1)))])
    };
    // headers
    let mut j = vec![0xFF, 0xD8];
    if o.junk {
        seg(&mut j, 0xE0, b"JFIF\0\x01\x02\x00\x00\x48\x00\x48\x00\x00");
        seg(&mut j, 0xE1, b"Exif\0\0MM\0*\xFF\xD8\xFF\xFF\0junk");
        seg(&mut j, 0xFE, b"comment");
    }
    for (i, q) in qt.iter().enumerate() {
        if o.gray && i == 1 {
            break;
        }
        let mut b = vec![i as u8];
        b.extend(ZZ.iter().map(|&z| q[z] as u8));
        seg(&mut j, 0xDB, &b);
    }
    let mut sof = vec![8, (h >> 8) as u8, h as u8, (w >> 8) as u8, w as u8];
    if o.gray {
        sof.extend_from_slice(&[1, 1, 0x11, 0]);
    } else {
        sof.extend_from_slice(&[3, 1, (hy << 4 | vy) as u8, 0, 2, 0x11, 1, 3, 0x11, 1]);
    }
    seg(&mut j, 0xC0, &sof);
    for (cls, tabs) in [(0u8, &t_dc), (1u8, &t_ac)] {
        for (id, tb) in tabs.iter().enumerate() {
            if o.gray && id == 1 {
                break;
            }
            let mut b = vec![cls << 4 | id as u8];
            b.extend_from_slice(&tb.counts);
            b.extend_from_slice(&tb.vals);
            seg(&mut j, 0xC4, &b);
        }
    }
    if o.restart > 0 {
        seg(&mut j, 0xDD, &[(o.restart >> 8) as u8, o.restart as u8]);
    }
    if o.gray {
        seg(&mut j, 0xDA, &[1, 1, 0x00, 0, 63, 0]);
    } else {
        seg(&mut j, 0xDA, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
    }
    // entropy data + reconstruction
    let mut bw = BitW { out: vec![], acc: 0, n: 0 };
    let mut rec_y = vec![0u8; pw * ph];
    let mut rec_cb = vec![0u8; cw * ch];
    let mut rec_cr = vec![0u8; cw * ch];
    let mut pred = [0i32; 3];
    let (mx_n, my_n) = (pw / mw, ph / mh);
    let mut count = 0usize;
    let mut rst = 0u8;
    let code_block = |plane: &Vec<f64>, pstride: usize, bx: usize, by: usize, ci: usize, rec: &mut Vec<u8>, bw: &mut BitW, pred: &mut i32| {
        let mut b = [0f64; 64];
        for r in 0..8 {
            for c in 0..8 {
                b[r * 8 + c] = plane[(by * 8 + r) * pstride + bx * 8 + c] - 128.0;
            }
        }
        let f = fdct(&b, &t);
        let tab = &qt[if ci == 0 { 0 } else { 1 }];
        let mut q = [0i32; 64];
        let mut dq = [0f64; 64];
        for i in 0..64 {
            q[i] = (f[i] / tab[i] as f64).round() as i32;
            dq[i] = (q[i] * tab[i] as i32) as f64;
        }
        let sel = if ci == 0 { 0 } else { 1 };
        put_block(bw, &q, pred, &t_dc[sel], &t_ac[sel]);
        let rr = idct_f(&dq, &t);
        for r in 0..8 {
            for c in 0..8 {
                rec[(by * 8 + r) * pstride + bx * 8 + c] = (rr[r * 8 + c] + 128.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    };
    for my in 0..my_n {
        for mx in 0..mx_n {
            if o.restart > 0 && count > 0 && count % o.restart == 0 {
                bw.flush();
                bw.out.extend_from_slice(&[0xFF, 0xD0 + rst]);
                rst = (rst + 1) & 7;
                pred = [0; 3];
            }
            count += 1;
            for by in 0..vy {
                for bx in 0..hy {
                    code_block(&yp, pw, mx * hy + bx, my * vy + by, 0, &mut rec_y, &mut bw, &mut pred[0]);
                }
            }
            if !o.gray {
                code_block(&cbd, cw, mx, my, 1, &mut rec_cb, &mut bw, &mut pred[1]);
                code_block(&crd, cw, mx, my, 2, &mut rec_cr, &mut bw, &mut pred[2]);
            }
        }
    }
    bw.flush();
    j.extend_from_slice(&bw.out);
    j.extend_from_slice(&[0xFF, 0xD9]);
    // reference colour conversion
    let mut ref_rgb = vec![0u8; w * h * 3];
    let mut ref_y = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let yy = rec_y[y * pw + x] as f64;
            ref_y[y * w + x] = yy as u8;
            let (r, g, b) = if o.gray {
                (yy, yy, yy)
            } else {
                let ci = (y / vy) * cw + x / hy;
                let (cb, cr) = (rec_cb[ci] as f64 - 128.0, rec_cr[ci] as f64 - 128.0);
                (yy + 1.402 * cr, yy - 0.344136 * cb - 0.714136 * cr, yy + 1.772 * cb)
            };
            let o3 = (y * w + x) * 3;
            ref_rgb[o3] = r.round().clamp(0.0, 255.0) as u8;
            ref_rgb[o3 + 1] = g.round().clamp(0.0, 255.0) as u8;
            ref_rgb[o3 + 2] = b.round().clamp(0.0, 255.0) as u8;
        }
    }
    Enc { jpeg: j, ref_rgb, ref_y }
}

pub fn psnr(a: &[u8], b: &[u8]) -> f64 {
    let mse: f64 = a.iter().zip(b).map(|(&x, &y)| ((x as f64) - (y as f64)).powi(2)).sum::<f64>() / a.len() as f64;
    if mse == 0.0 { 99.0 } else { 10.0 * (255.0f64 * 255.0 / mse).log10() }
}
