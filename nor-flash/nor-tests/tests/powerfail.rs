//! Exhaustive power-fail testing of nor-log: for every step N of a scripted workload (one step = one programmed byte
//! or one sixteenth of an erase), cut power at step N, remount, check the invariants, finish the workload.
mod common;
use common::*;
use nor_core::Error;
use nor_log::*;
use nor_sim::*;
use std::sync::atomic::{AtomicU64, Ordering};

static CUTS: AtomicU64 = AtomicU64::new(0);
static DOUBLE: AtomicU64 = AtomicU64::new(0);

fn models(w: &[W]) -> Vec<Model> {
    let mut v = vec![Model::default()];
    for op in w {
        let mut m = v.last().unwrap().clone();
        apply(&mut m, op);
        v.push(m);
    }
    v
}

/// Run ops from `from` until power loss; returns (sim, index of the interrupted op or None).
fn run(sim: SimNor, w: &[W], from: usize) -> (SimNor, Option<usize>) {
    let mut s = match Store::mount(sim, cfg()) {
        Ok(s) => s,
        Err(e) => panic!("mount failed: {e:?}"),
    };
    for (i, op) in w.iter().enumerate().skip(from) {
        match do_op(&mut s, op) {
            Ok(()) => {}
            Err(Error::PowerLoss) => return (s.into_flash(), Some(i)),
            Err(e) => panic!("op {i} {op:?} failed: {e:?}"),
        }
    }
    (s.into_flash(), None)
}

fn check_after_cut(sim: SimNor, w: &[W], ms: &[Model], i: usize, ctx: &str) -> SimNor {
    let mut sim = sim;
    sim.power_on();
    let mut s = Store::mount(sim, cfg()).unwrap_or_else(|e| panic!("{ctx}: remount failed {e:?}"));
    let got = snapshot(&mut s).unwrap_or_else(|e| panic!("{ctx}: snapshot {e:?}"));
    assert!(got == ms[i] || got == ms[i + 1], "{ctx}: op {i} {:?}: state neither before nor after\n got {got:?}\n before {:?}\n after {:?}", w[i], ms[i], ms[i + 1]);
    s.audit().unwrap_or_else(|e| panic!("{ctx}: audit {e:?}"));
    let sim = s.into_flash();
    sim
}

fn finish(sim: SimNor, w: &[W], ms: &[Model], i: usize, ctx: &str) {
    // continue the workload (re-issuing the interrupted op is idempotent) and check the end state
    let (sim, cut) = run(sim, w, i);
    assert!(cut.is_none(), "{ctx}");
    let mut s = Store::mount(sim, cfg()).unwrap();
    assert_eq!(&snapshot(&mut s).unwrap(), ms.last().unwrap(), "{ctx}: final state");
    s.audit().unwrap_or_else(|e| panic!("{ctx}: final audit {e:?}"));
}

static ERASE_CUTS: AtomicU64 = AtomicU64::new(0);

fn single_cut_sweep(w: &[W], torn: Torn) -> u64 {
    let ms = models(w);
    // baseline run to count steps
    let (sim0, cut) = run(sim(), w, 0);
    assert!(cut.is_none());
    let total = sim0.steps_done();
    let erase_steps = sim0.stats().erase_slices;
    println!("  baseline: {total} steps = {} programmed bytes + {erase_steps} erase slices", sim0.stats().bytes_programmed);
    ERASE_CUTS.fetch_add(erase_steps, Ordering::Relaxed);
    let mut tried = 0;
    for n in 0..total {
        let mut sim = sim();
        sim.faults.cut_at = Some(n);
        sim.faults.torn = torn;
        sim.faults.seed = n;
        let (sim, cut) = run(sim, w, 0);
        let i = cut.unwrap_or_else(|| panic!("cut {n} never happened"));
        let ctx = format!("cut {n}/{total} {torn:?}");
        let sim = check_after_cut(sim, w, &ms, i, &ctx);
        finish(sim, w, &ms, i, &ctx);
        tried += 1;
        CUTS.fetch_add(1, Ordering::Relaxed);
    }
    tried
}

#[test]
fn exhaustive_single_cut_clean() {
    let w = gen_workload(1, 160, 44);
    let n = single_cut_sweep(&w, Torn::Clean);
    println!("clean: {n} cut points, workload of {} ops", w.len());
    assert!(n > 6000);
}

#[test]
fn exhaustive_single_cut_torn() {
    let w = gen_workload(2, 160, 44);
    let n = single_cut_sweep(&w, Torn::Random);
    println!("torn: {n} cut points, workload of {} ops", w.len());
    assert!(n > 6000);
}

#[test]
fn exhaustive_single_cut_gc_heavy() {
    // few keys, big values: GC and sector rotation in nearly every op
    let mut w = gen_workload(3, 90, 48);
    for (i, x) in w.iter_mut().enumerate() {
        if let W::Put(k, v) = x {
            *k = i % 3;
            v.resize(48, i as u8);
        }
    }
    let n = single_cut_sweep(&w, Torn::Random);
    println!("gc-heavy torn: {n} cut points");
}

#[test]
fn double_cut_during_recovery_and_continuation() {
    // power fails, restarts, runs on (GC may be half done), fails again at a random later step
    let w = gen_workload(4, 90, 44);
    let ms = models(&w);
    let (sim0, _) = run(sim(), &w, 0);
    let total = sim0.steps_done();
    let mut r = Rng::new(5);
    for round in 0..2500u64 {
        let n1 = r.below(total);
        let mut a = sim();
        a.faults.cut_at = Some(n1);
        a.faults.torn = if round % 2 == 0 { Torn::Random } else { Torn::Clean };
        a.faults.seed = round;
        let (a, cut) = run(a, &w, 0);
        let i = cut.unwrap();
        let ctx = format!("double round {round} first cut {n1}");
        let mut a = check_after_cut(a, &w, &ms, i, &ctx);
        let gap = r.below(900);
        a.faults.cut_at = Some(a.steps_done() + gap);
        let (b, cut2) = run(a, &w, i);
        match cut2 {
            None => {
                let mut b = b;
                b.faults.cut_at = None;
                finish(b, &w, &ms, w.len() - 1, &ctx)
            }
            Some(j) => {
                assert!(j >= i);
                let ctx = format!("{ctx} second cut after +{gap}");
                let b = check_after_cut(b, &w, &ms, j, &ctx);
                finish(b, &w, &ms, j, &ctx);
                DOUBLE.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    println!("double-fault scenarios completed: {}", DOUBLE.load(Ordering::Relaxed));
}


#[test]
fn cut_at_every_erase_slice_long_workload() {
    // a long workload (many sector reuses) cut at every single erase slice, clean and torn
    let w = gen_workload(8, 700, 48);
    let ms = models(&w);
    let mut base = sim();
    base.faults.log_erase_steps = true;
    let (base, cut) = run(base, &w, 0);
    assert!(cut.is_none());
    let steps: Vec<u64> = base.erase_step_log().to_vec();
    assert!(steps.len() >= 400, "only {} erase slices", steps.len());
    for torn in [Torn::Clean, Torn::Random] {
        for &n in &steps {
            let mut a = sim();
            a.faults.cut_at = Some(n);
            a.faults.torn = torn;
            a.faults.seed = n ^ 0x55;
            let (a, cut) = run(a, &w, 0);
            let i = cut.expect("cut");
            let ctx = format!("erase-slice cut {n} {torn:?}");
            let a = check_after_cut(a, &w, &ms, i, &ctx);
            finish(a, &w, &ms, i, &ctx);
            ERASE_CUTS2.fetch_add(1, Ordering::Relaxed);
        }
    }
    println!("erase-slice cut points tried: {}", ERASE_CUTS2.load(Ordering::Relaxed));
}

static ERASE_CUTS2: AtomicU64 = AtomicU64::new(0);

#[test]
fn z_summary() {
    // runs last alphabetically; prints totals when the whole file runs in one process
    println!("TOTAL single cuts so far: {} (of which inside erases: {}), double-fault scenarios: {}", CUTS.load(Ordering::Relaxed), ERASE_CUTS.load(Ordering::Relaxed), DOUBLE.load(Ordering::Relaxed));
}
