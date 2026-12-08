#![allow(dead_code)]
use nor_core::Error;
use nor_log::{Config, Op, Store};
use nor_sim::*;

pub const NK: usize = 10;
pub type Model = [Option<Vec<u8>>; NK];

pub fn key(i: usize) -> Vec<u8> {
    format!("key{i}").into_bytes()
}

#[derive(Clone, Debug)]
pub enum W {
    Put(usize, Vec<u8>),
    Del(usize),
    Batch(Vec<W>),
}

pub fn apply(m: &mut Model, w: &W) {
    match w {
        W::Put(k, v) => m[*k] = Some(v.clone()),
        W::Del(k) => m[*k] = None,
        W::Batch(v) => v.iter().for_each(|x| apply(m, x)),
    }
}

pub fn gen_workload(seed: u64, n: usize, max_val: usize) -> Vec<W> {
    // keys 5..9 are "cold": written once at the start, rarely touched afterwards, so GC has live data to relocate
    let mut r = Rng::new(seed);
    let mut out = Vec::new();
    for i in 0..n.min(5) {
        let mut v = vec![0u8; 20 + i];
        r.fill(&mut v);
        out.push(W::Put(5 + i, v));
    }
    for i in out.len()..n {
        let kind = r.below(10);
        let pick = |r: &mut Rng| if r.below(12) == 0 { 5 + r.below(5) as usize } else { r.below(5) as usize };
        let val = |r: &mut Rng| {
            let len = r.below(max_val as u64 + 1) as usize;
            let mut v = vec![0u8; len];
            r.fill(&mut v);
            if len > 0 {
                v[0] = i as u8;
            }
            v
        };
        let w = match kind {
            0..=5 => W::Put(pick(&mut r), val(&mut r)),
            6 | 7 => W::Del(pick(&mut r)),
            _ => {
                let c = 2 + r.below(2) as usize;
                let mut b = Vec::new();
                for _ in 0..c {
                    if r.below(4) == 0 {
                        b.push(W::Del(pick(&mut r)));
                    } else {
                        b.push(W::Put(pick(&mut r), val(&mut r)));
                    }
                }
                W::Batch(b)
            }
        };
        out.push(w);
    }
    out
}

pub fn do_op<F: nor_core::NorFlash>(s: &mut Store<F>, w: &W) -> Result<(), Error> {
    match w {
        W::Put(k, v) => s.put(&key(*k), v),
        W::Del(k) => s.delete(&key(*k)),
        W::Batch(v) => {
            let keys: Vec<Vec<u8>> = v
                .iter()
                .map(|x| match x {
                    W::Put(k, _) | W::Del(k) => key(*k),
                    _ => unreachable!(),
                })
                .collect();
            let ops: Vec<Op> = v
                .iter()
                .zip(&keys)
                .map(|(x, k)| match x {
                    W::Put(_, val) => Op::Put(k, val),
                    W::Del(_) => Op::Delete(k),
                    _ => unreachable!(),
                })
                .collect();
            s.batch(&ops)
        }
    }
}

pub fn snapshot<F: nor_core::NorFlash>(s: &mut Store<F>) -> Result<Model, Error> {
    let mut m: Model = Default::default();
    let mut buf = [0u8; 256];
    for i in 0..NK {
        if let Some(n) = s.get(&key(i), &mut buf)? {
            m[i] = Some(buf[..n].to_vec());
        }
    }
    let mut live = 0;
    let n = s.for_each_live(|k, _| {
        assert!(k.starts_with(b"key"));
        live += 1;
    })?;
    assert_eq!(n, live);
    assert_eq!(n as usize, m.iter().flatten().count(), "for_each_live disagrees with get");
    Ok(m)
}

pub const SSZ: u32 = 512;
pub fn sim() -> SimNor {
    SimNor::new(SimConfig::small(4096, SSZ, 64))
}
pub fn cfg() -> Config {
    Config { base: 0, sectors: 6, max_key: 8, max_value: 48 }
}
