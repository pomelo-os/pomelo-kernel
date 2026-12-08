mod common;
use common::*;
use nor_core::{Error, NorFlash};
use nor_log::*;
use nor_sim::*;

#[test]
fn basic_put_get_delete_batch() {
    let mut s = Store::mount(sim(), cfg()).unwrap();
    let mut b = [0u8; 64];
    assert_eq!(s.get(b"a", &mut b).unwrap(), None);
    s.put(b"a", b"one").unwrap();
    s.put(b"b", b"").unwrap();
    assert_eq!(s.get(b"a", &mut b).unwrap(), Some(3));
    assert_eq!(&b[..3], b"one");
    assert_eq!(s.get(b"b", &mut b).unwrap(), Some(0));
    s.put(b"a", b"two!").unwrap();
    assert_eq!(s.value_len(b"a").unwrap(), Some(4));
    s.delete(b"a").unwrap();
    assert_eq!(s.get(b"a", &mut b).unwrap(), None);
    let w0 = s.counters.records_written;
    s.delete(b"a").unwrap(); // absent: no write
    assert_eq!(s.counters.records_written, w0);
    s.batch(&[Op::Put(b"x", b"1"), Op::Put(b"y", b"2"), Op::Delete(b"b")]).unwrap();
    assert_eq!(s.get(b"y", &mut b).unwrap(), Some(1));
    assert_eq!(s.get(b"b", &mut b).unwrap(), None);
    // limits
    assert_eq!(s.put(b"", b"x"), Err(Error::InvalidArg));
    assert_eq!(s.put(b"123456789", b"x"), Err(Error::InvalidArg));
    assert_eq!(s.put(b"k", &[0; 49]), Err(Error::InvalidArg));
    assert_eq!(s.get(b"x", &mut []), Err(Error::InvalidArg));
    assert_eq!(s.batch(&[]), Err(Error::InvalidArg));
    let many: Vec<Op> = (0..9).map(|_| Op::Delete(b"x")).collect();
    assert_eq!(s.batch(&many), Err(Error::InvalidArg));
    s.audit().unwrap();
    // remount sees the same
    let f = s.into_flash();
    let mut s = Store::mount(f, cfg()).unwrap();
    assert_eq!(s.get(b"x", &mut b).unwrap(), Some(1));
    s.audit().unwrap();
}

#[test]
fn bad_geometry() {
    assert!(Store::mount(sim(), Config { sectors: 2, ..cfg() }).is_err());
    assert!(Store::mount(sim(), Config { sectors: 9, ..cfg() }).is_err());
    assert!(Store::mount(sim(), Config { base: 100, ..cfg() }).is_err());
    assert!(Store::mount(sim(), Config { max_value: 400, ..cfg() }).is_err());
    assert!(Store::mount(sim(), Config { max_key: 65, ..cfg() }).is_err());
    assert!(Store::mount(sim(), Config { base: 2048, sectors: 6, ..cfg() }).is_err());
}

#[test]
fn gc_runs_and_model_holds() {
    let w = gen_workload(7, 400, 48);
    let mut s = Store::mount(sim(), cfg()).unwrap();
    let mut m: Model = Default::default();
    for (i, op) in w.iter().enumerate() {
        do_op(&mut s, op).unwrap_or_else(|e| panic!("op {i} {op:?}: {e:?}"));
        apply(&mut m, op);
        if i % 20 == 0 {
            assert_eq!(snapshot(&mut s).unwrap(), m);
            s.audit().unwrap();
        }
    }
    assert!(s.counters.gc_runs > 10, "gc did not run: {:?}", s.counters);
    assert_eq!(snapshot(&mut s).unwrap(), m);
    let a = s.audit().unwrap();
    assert_eq!(a.live_keys as usize, m.iter().flatten().count());
    let mut s = Store::mount(s.into_flash(), cfg()).unwrap();
    assert_eq!(snapshot(&mut s).unwrap(), m);
    assert_eq!(s.audit().unwrap().stats.free_sectors >= 1, true);
}

#[test]
fn wear_leveling_spreads_erases_including_static_data() {
    let mut s = Store::mount(sim(), cfg()).unwrap();
    for i in 0..3 {
        s.put(format!("static{i}").as_bytes(), &[i as u8; 40]).unwrap();
    }
    for i in 0..3000u32 {
        s.put(b"hot", &i.to_le_bytes()).unwrap();
    }
    let sim = s.into_flash();
    let ec: Vec<u32> = sim.erase_counts()[..6].to_vec();
    let (mn, mx) = (*ec.iter().min().unwrap(), *ec.iter().max().unwrap());
    assert!(mx > 20, "{ec:?}");
    assert!(mx - mn <= 2, "uneven wear {ec:?}");
    // static keys still there
    let mut s = Store::mount(sim, cfg()).unwrap();
    let mut b = [0u8; 48];
    assert_eq!(s.get(b"static2", &mut b).unwrap(), Some(40));
}

#[test]
fn nospace_is_clean_and_recoverable() {
    let mut s = Store::mount(sim(), cfg()).unwrap();
    let mut stored = Vec::new();
    let mut hit = false;
    for i in 0..200 {
        let k = format!("n{i}");
        match s.put(k.as_bytes(), &[i as u8; 48]) {
            Ok(()) => stored.push(k),
            Err(Error::NoSpace) => {
                hit = true;
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(hit);
    println!("NOSPACE after {} records of 48 B (6 sectors x 512)", stored.len());
    assert!(stored.len() >= 20, "only {} stored", stored.len());
    // everything stored is intact; deleting frees space for a new put
    let mut b = [0u8; 48];
    for (i, k) in stored.iter().enumerate() {
        assert_eq!(s.get(k.as_bytes(), &mut b).unwrap(), Some(48));
        assert_eq!(b[0], i as u8);
    }
    for k in stored.iter().take(5) {
        s.delete(k.as_bytes()).unwrap_or_else(|e| panic!("delete {e:?}"));
    }
    s.put(b"fresh", &[1; 48]).unwrap();
    s.audit().unwrap();
}

#[test]
fn reads_never_write() {
    let mut s = Store::mount(sim(), cfg()).unwrap();
    for i in 0..30 {
        s.put(format!("k{i}").as_bytes(), &[i as u8; 20]).unwrap();
    }
    let sim = s.into_flash();
    let before = sim.stats().program_ops + sim.stats().erase_ops;
    let mut s = Store::mount(sim, cfg()).unwrap();
    let mut b = [0u8; 48];
    for i in 0..30 {
        s.get(format!("k{i}").as_bytes(), &mut b).unwrap();
    }
    s.audit().unwrap();
    let sim = s.into_flash();
    assert_eq!(sim.stats().program_ops + sim.stats().erase_ops, before, "mount/get/audit must not write");
}

#[test]
fn silent_program_and_erase_failures_do_not_lose_committed_data() {
    // failed (silent) page programs / erases are caught by read-back inside the store
    let w = gen_workload(11, 150, 40);
    for fail_at in (1..200u64).step_by(7) {
        for erase in [false, true] {
            let mut sim = sim();
            if erase {
                sim.faults.fail_erase = Some(fail_at % 12 + 1);
            } else {
                sim.faults.fail_program = Some(fail_at);
            }
            sim.faults.fail_mode = if fail_at % 2 == 0 { FailMode::NoChange } else { FailMode::Partial };
            let mut s = Store::mount(sim, cfg()).unwrap();
            let mut m: Model = Default::default();
            for op in &w {
                let before = m.clone();
                match do_op(&mut s, op) {
                    Ok(()) => apply(&mut m, op),
                    Err(_) => {
                        // failure reported; state must be old or new, store remains usable
                        let got = snapshot(&mut s).unwrap();
                        let mut after = before.clone();
                        apply(&mut after, op);
                        assert!(got == before || got == after);
                        m = got;
                    }
                }
            }
            assert_eq!(snapshot(&mut s).unwrap(), m);
            s.audit().unwrap();
        }
    }
}

#[test]
fn bit_flips_never_return_wrong_data() {
    // every value returned must be one that was once written for that key
    let w = gen_workload(21, 120, 40);
    for seed in 0..300u64 {
        let mut sim = sim();
        sim.faults.seed = seed;
        let mut s = Store::mount(sim, cfg()).unwrap();
        let mut hist: Vec<Vec<Vec<u8>>> = vec![vec![]; NK];
        for op in &w {
            do_op(&mut s, op).unwrap();
            fn rec(h: &mut Vec<Vec<Vec<u8>>>, w: &W) {
                match w {
                    W::Put(k, v) => h[*k].push(v.clone()),
                    W::Batch(b) => b.iter().for_each(|x| rec(h, x)),
                    _ => {}
                }
            }
            rec(&mut hist, op);
        }
        let mut sim = s.into_flash();
        let mut r = Rng::new(seed + 1000);
        let n = 1 + r.below(6) as u32;
        for _ in 0..n {
            sim.flip_bit(r.below(3072) as u32, r.below(8) as u8);
        }
        match Store::mount(sim, cfg()) {
            Err(_) => continue,
            Ok(mut s) => {
                let mut b = [0u8; 64];
                for i in 0..NK {
                    if let Ok(Some(n)) = s.get(&key(i), &mut b) {
                        assert!(hist[i].iter().any(|v| v[..] == b[..n]), "seed {seed}: key {i} returned a value never written");
                    }
                }
                let _ = s.audit();
                // still operable
                let _ = s.put(b"after", b"flip");
            }
        }
    }
}

#[test]
fn read_disturb_and_garbage_images_do_not_panic() {
    let mut r = Rng::new(99);
    for round in 0..300 {
        let mut sim = sim();
        // random content: pure noise, noise with valid headers, partially erased
        let mem = sim.mem_mut();
        match round % 3 {
            0 => r.fill(mem),
            1 => {
                for b in mem.iter_mut() {
                    *b = if r.below(4) == 0 { r.byte() } else { 0xFF };
                }
            }
            _ => {
                let mut s = Store::mount(SimNor::new(SimConfig::small(4096, SSZ, 64)), cfg()).unwrap();
                for i in 0..40 {
                    let _ = s.put(&key(i % NK), &[i as u8; 30]);
                }
                let f = s.into_flash();
                mem.copy_from_slice(f.mem());
                for _ in 0..20 {
                    let a = r.below(3072) as usize;
                    mem[a] = r.byte();
                }
            }
        }
        if let Ok(mut s) = Store::mount(sim, cfg()) {
            let mut b = [0u8; 64];
            for i in 0..NK {
                let _ = s.get(&key(i), &mut b);
            }
            let _ = s.for_each_live(|_, _| {});
            let _ = s.put(b"x", b"y");
            let _ = s.audit();
        }
    }
}

#[test]
fn works_with_one_small_stack_footprint() {
    // sanity: the store struct itself is small (bounded RAM design)
    let sz = std::mem::size_of::<Store<SimNor>>() - std::mem::size_of::<SimNor>();
    assert!(sz < 1200, "store RAM footprint {sz}");
}

#[test]
fn runs_in_a_16k_stack_and_reports_ram() {
    // Whole store workload (puts, GC, batch, fs-sized values) inside a thread with a 16 KiB stack, optimised build.
    // The simulator and the test model live on the heap; only the store's own frames count against the stack.
    let h = std::thread::Builder::new()
        .stack_size(16 * 1024)
        .spawn(|| {
            let mut s = Store::mount(sim(), cfg()).unwrap();
            let mut b = [0u8; 48];
            for i in 0..600u32 {
                let k = [b'k', (i % 9) as u8 + b'0'];
                s.put(&k, &[i as u8; 40]).unwrap();
                if i % 7 == 0 {
                    s.batch(&[Op::Put(b"a", b"1"), Op::Delete(&k)]).unwrap();
                }
                s.get(&k, &mut b).unwrap();
            }
            s.audit().unwrap();
            s.for_each_live(|_, _| {}).unwrap();
        })
        .unwrap();
    h.join().unwrap();
    println!("RAM of Store<()> bookkeeping: {} bytes", std::mem::size_of::<Store<SimNor>>() - std::mem::size_of::<SimNor>());
}

#[test]
fn garbage_after_the_tail_closes_the_sector() {
    // a byte programmed after the last record (e.g. by an interrupted program that skipped ahead) must not be
    // appended over: the sector is treated as full and a new one is started
    let mut s = Store::mount(sim(), cfg()).unwrap();
    s.put(b"a", b"1").unwrap();
    let st = s.stats();
    let mut sim = s.into_flash();
    let a = st.active.unwrap() * 512 + st.write_off + 100;
    sim.program(a, &[0x5A]).unwrap();
    let mut s = Store::mount(sim, cfg()).unwrap();
    assert_eq!(s.stats().write_off, 512, "sector must be closed");
    s.put(b"b", b"2").unwrap();
    let mut b = [0u8; 8];
    assert_eq!(s.get(b"a", &mut b).unwrap(), Some(1));
    assert_eq!(s.get(b"b", &mut b).unwrap(), Some(1));
    assert_ne!(s.stats().active, st.active);
    s.audit().unwrap();
}
