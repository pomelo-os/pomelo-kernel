#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pomelo rv32 test harness: boots the kernel on QEMU virt (RV32, no MMU) and checks the serial output.

Modes (each is one QEMU boot of an ELF built by build-rv32.sh):
  plain    ESP32-C3-like core: RV32IMC, no A/F/D, PMP without Smepmp        (kernel: riscv32imc)
  smepmp   same, with Smepmp (mseccfg.MML) so kernel text is M-only          (kernel: riscv32imc)
  aext     RV32IMAC (C5/C6 class): spinlock uses amo/CAS instead of a flag   (kernel: riscv32imac)
  imafc    RV32IMAFC (P4 class), F enabled but unused by the kernel           (kernel: riscv32imafc)
Every `TEST name: PASS|FAIL` line of the U-mode driver and every `ktest name: ok|FAIL` line of the kernel self-test thread is one case;
the harness adds its own cases (banner, timer-preemption interleaving, boot time budget, no kernel panic, clean power-off).
Verified on QEMU only: nothing here ran on ESP32 hardware.  Timing numbers are QEMU TCG with -icount shift=0: instruction counts are
exact, microseconds are virtual time (1 instruction = 1 ns), so only ratios are meaningful.
  psram    imafc build with feature psram-sim: a second RAM region is the PSRAM arena (heap policy tests)
  smp      imafc build with feature smp on `-smp 2`: two harts, FP + atomics + big kernel lock + IPIs
  (the default `all` runs the four original modes plus psram and smp; chip-p4 is compile-only: --mode p4-image checks its ELF layout)
Usage: rv32-test.py [--mode plain|smepmp|aext|imafc|psram|smp|p4-image|all] [--elf-dir DIR] [--qemu PATH] [-v]
"""
import argparse, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
BASE_CPU = 'a=false,f=false,d=false,zawrs=false,zfa=false,zfh=false,zfhmin=false,zcf=false,zcd=false,zve32f=false,mmu=false,c=true'
IMAFC_CPU = 'rv32,a=true,f=true,d=false,zfh=false,zfhmin=false,zcd=false,zve32f=false,mmu=false,c=true'
# mode -> (elf name stem, -cpu string)
MODES = {
    'plain': ('riscv32imc', 'rv32,' + BASE_CPU),
    'smepmp': ('riscv32imc', 'rv32,' + BASE_CPU + ',smepmp=true'),
    'aext': ('riscv32imac', 'rv32,a=true,f=false,d=false,zfa=false,zfh=false,zfhmin=false,zcf=false,zcd=false,zve32f=false,mmu=false,c=true'),
    'imafc': ('riscv32imafc', IMAFC_CPU),
    # extra builds (build-rv32.sh --tag ...): second RAM region as PSRAM stand-in; two harts (-smp 2) on the P4-class ISA
    'psram': ('riscv32imafc-psram', IMAFC_CPU),
    'smp': ('riscv32imafc-smp', IMAFC_CPU),
}
# per-mode facts the harness checks: A extension, F extension, harts, PSRAM present
FACTS = {
    'plain': dict(a=False, f=False, harts=1, psram=False), 'smepmp': dict(a=False, f=False, harts=1, psram=False),
    'aext': dict(a=True, f=False, harts=1, psram=False), 'imafc': dict(a=True, f=True, harts=1, psram=False),
    'psram': dict(a=True, f=True, harts=1, psram=True), 'smp': dict(a=True, f=True, harts=2, psram=False),
}
SMP_KTESTS = ['smp-online', 'smp-pmp-per-hart', 'smp-concurrent', 'smp-atomic-counter', 'smp-spinlock-contention', 'smp-global-runqueue']
FP_TESTS = ['fp-concurrent', 'fp-lazy-dirty-tracking', 'fp-int-tasks-untouched']
KTESTS = ['heap', 'pmp-budget', 'pmp-merge', 'pmp-wx', 'pmp-locked', 'preempt', 'waitqueue-wake', 'waitqueue-timeout']
# ---- storage (BEGIN): printed by stor_ktest.rs as `ktest stor-NAME` ----
KTESTS += ['stor-' + n for n in ('blk-cache', 'blk-registry', 'nor-semantics', 'nor-wear', 'spi-nor-driver', 'pfs-basic', 'pfs-full', 'pfs-wear',
          'pfs-powerfail', 'pfs-chained-cuts', 'pfs-fuzz', 'ota-powerfail', 'kv-store', 'sd-bus', 'sd-spi', 'emmc', 'pfs-on-sd', 'stack')]
# ---- storage (END) ----
TESTS_COMMON = [
    'syscall-edge', 'preempt-user', 'pmp-oob-read', 'pmp-null-read', 'pmp-oob-write', 'pmp-mmio-write', 'stack-overflow-guard', 'stack-canary',
    'wx-exec-data', 'wx-write-text', 'illegal-instruction', 'syscall-fuzz-600', 'syscall-fuzz-600-b', 'audit-ring', 'heap-exhaustion-task',
    'pmp-region-budget', 'heap-exhaustion-kernel', 'fork-bomb-limit', 'ipc-pipe-mq', 'pipe-anonymous', 'ramfs-roundtrip', 'credentials',
    # ---- storage (BEGIN) ----
    'stor-flash-roundtrip', 'stor-flash-rename-unlink', 'stor-sd-roundtrip', 'stor-raw-root', 'stor-nonroot-denied', 'stor-survives-denials',
    'stor-flash-gc-wear', 'stor-kernel-stack',
    # ---- storage (END) ----
    'audit-ring-2', 'rng', 'sleep', 'psram-task-placement',
]
BOOT_BUDGET_US_MTTCG = 200_000   # SMP mode only (real-time microseconds under multi-threaded TCG)
BOOT_BUDGET_INSTR = 100_000   # instructions from rust_main to the first user instruction (measured ~14k incl. console banner)


def run_qemu(qemu, elf, cpu, timeout, smp=1):
    # Single-hart modes: -icount (exact instruction counts, deterministic).  SMP: QEMU's icount runs the harts in coarse round-robin
    # slices on one host thread, which hides races and starves the second hart; use MTTCG (one host thread per hart) so that the two
    # harts really execute at the same time.  Its instruction counts are not exact and timings are real time.
    cmd = [qemu, '-M', 'virt', '-bios', 'none', '-kernel', elf, '-nographic', '-m', '8M', '-smp', str(smp), '-cpu', cpu]
    cmd += ['-accel', 'tcg,thread=multi'] if smp > 1 else ['-icount', 'shift=0,sleep=off']
    cmd += ['-monitor', 'none']
    t0 = time.time()
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, stdin=subprocess.DEVNULL)
        out, rc = p.stdout.decode('utf-8', 'replace'), p.returncode
    except subprocess.TimeoutExpired as e:
        out, rc = (e.stdout or b'').decode('utf-8', 'replace'), 'timeout'
    return out.replace('\r', ''), rc, time.time() - t0


class Report:
    def __init__(self, verbose):
        self.cases, self.verbose = [], verbose

    def add(self, mode, name, ok, detail=''):
        self.cases.append((mode, name, ok, detail))
        if self.verbose or not ok:
            print('  [%s] %-4s %s %s' % (mode, 'PASS' if ok else 'FAIL', name, detail))


def check_mode(mode, out, rc, wall, rep, numbers):
    add = lambda n, ok, d='': rep.add(mode, n, ok, d)
    smep = mode == 'smepmp'
    fx = FACTS[mode]
    m = re.search(r'^Pomelo rv32 [\d.]+ \[(\S+)\] hart (\d+) (A-ext|no-A) RAM heap (\d+) KiB, PMP (\d+) entries granule (\d+), Smepmp (on \(MML\)|absent)', out, re.M)
    add('boot-banner', bool(m), m.group(0)[:100] if m else out[:200].replace('\n', ' | '))
    if m:
        add('isa-matches-mode', (m.group(3) == 'A-ext') == fx['a'], m.group(3))
        add('smepmp-detected', (m.group(7) != 'absent') == smep, m.group(7))
        add('pmp-16-entries', m.group(5) == '16')
    # lock implementation, FPU handling, hart count and PSRAM are what the build says they are (cfg selection checked at run time)
    m = re.search(r'^config: lock (\S+), FPU (\S+), harts (\d+), PSRAM (\d+) KiB', out, re.M)
    want = ('amo-spinlock' if fx['a'] else 'irq-mask-flag', 'lazy-FS' if fx['f'] else 'none', str(fx['harts']))
    add('config-matches-mode', bool(m) and m.groups()[:3] == want and ((int(m.group(4)) > 0) == fx['psram']), m.group(0) if m else 'missing')
    if fx['harts'] > 1:
        add('smp-all-harts-online', 'smp: %d of %d harts online' % (fx['harts'], fx['harts']) in out)
    add('no-kernel-panic', 'KERNEL PANIC' not in out)
    ktests = KTESTS + ['spinlock-basic', 'atomics'] + (['psram-regions'] if fx['psram'] else []) + (SMP_KTESTS if fx['harts'] > 1 else [])
    for k in ktests:
        r = re.search(r'^ktest %s: (ok|FAIL)(.*)$' % re.escape(k), out, re.M)
        add('ktest-' + k, bool(r) and r.group(1) == 'ok', r.group(2).strip() if r else 'missing')
    add('ktest-summary', 'ktest summary: PASS' in out)
    tests = TESTS_COMMON + ['ktext-hidden-from-U' if smep else 'ktext-readable-from-U'] + (FP_TESTS if fx['f'] else []) + (['smp-user-concurrent'] if fx['harts'] > 1 else [])
    for t in tests:
        r = re.search(r'^TEST %s: (PASS|FAIL)(.*)$' % re.escape(t), out, re.M)
        add(t, bool(r) and r.group(1) == 'PASS', r.group(2).strip() if r else 'missing')
    # timer preemption: two tasks that never yield must interleave on the console
    r = re.search(r'^preempt: ([AB]+)$', out, re.M)
    s = r.group(1) if r else ''
    flips = sum(1 for a, b in zip(s, s[1:]) if a != b)
    add('timer-preemption-interleave', 'A' in s and 'B' in s and flips >= 3, 'output "%s", %d alternations' % (s, flips))
    r = re.search(r'^boot: first user task starts (\d+) instructions / (\d+) us', out, re.M)
    if r and fx['harts'] == 1:
        numbers[mode]['boot_instr'], numbers[mode]['boot_us'] = int(r.group(1)), int(r.group(2))
    elif r:
        numbers[mode]['boot_us(MTTCG)'] = int(r.group(2))
    if fx['harts'] > 1:
        # MTTCG: instret is not exact, so budget the (host real-time) microseconds instead
        add('boot-time-to-first-user-task', bool(r) and int(r.group(2)) < BOOT_BUDGET_US_MTTCG, '%s us (MTTCG, instruction count not exact)' % (r.group(2) if r else '?'))
    else:
        add('boot-time-to-first-user-task', bool(r) and int(r.group(1)) < BOOT_BUDGET_INSTR, '%s instructions' % (r.group(1) if r else '?'))
    r = re.search(r'^bench ctxswitch-kernel: (\d+) instructions/switch', out, re.M)
    if r and fx['harts'] == 1:
        numbers[mode]['ctx_kernel'] = int(r.group(1))
    add('bench-ctxswitch-kernel', bool(r), r.group(0) if r else '')
    r = re.search(r'^bench ctxswitch-user: (\d+) instructions/switch', out, re.M)
    if r and fx['harts'] == 1:
        numbers[mode]['ctx_user'] = int(r.group(1))
    add('bench-ctxswitch-user', bool(r), r.group(0)[:60] if r else '')
    r = re.search(r'^RESULT: (\d+) passed, (\d+) failed', out, re.M)
    add('driver-result', bool(r) and r.group(2) == '0', r.group(0) if r else 'missing')
    # the kernel survived every fault/exhaustion test iff the driver (a task) got to the end and powered the machine off cleanly
    add('kernel-survived-and-poweroff-clean', rc == 0 and 'init exited with status 0' in out, 'qemu rc=%s, %.1fs wall' % (rc, wall))
    for key in ('fuzz', 'heap', 'bomb', 'region', 'wx'):
        for line in re.findall(r'^(%s:.*)$' % key, out, re.M):
            numbers[mode].setdefault('info', []).append(line)


def elf_info(path):
    """Minimal ELF32-LE reader: (entry, [(type, vaddr, paddr, filesz, memsz, flags)], {symbol: value})."""
    import struct
    d = open(path, 'rb').read()
    assert d[:4] == b'\x7fELF' and d[4] == 1 and d[5] == 1, 'not ELF32 LE'
    (etype, mach, _, entry, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from('<HHIIIIIHHHHHH', d, 16)
    segs = [struct.unpack_from('<IIIIIIII', d, phoff + i * phentsize) for i in range(phnum)]
    segs = [(t, va, pa, fs, ms, fl) for (t, off, va, pa, fs, ms, fl, al) in segs]
    syms = {}
    for i in range(shnum):
        (nm, ty, fl, addr, off, size, link, info, al, es) = struct.unpack_from('<IIIIIIIIII', d, shoff + i * shentsize)
        if ty == 2:  # SYMTAB
            (_, _, _, _, stroff, _, _, _, _, _) = struct.unpack_from('<IIIIIIIIII', d, shoff + link * shentsize)
            for j in range(size // 16):
                (n, v, sz, inf, oth, shn) = struct.unpack_from('<IIIBBH', d, off + j * 16)
                e = d.index(b'\0', stroff + n)
                syms[d[stroff + n:e].decode()] = v
    return mach, entry, segs, syms


def check_p4_image(rep, elf):
    add = lambda n, ok, d='': rep.add('p4-image', n, ok, d)
    if not os.path.exists(elf):
        add('elf-present', False, elf + ' (run build-rv32.sh --chip p4 --target riscv32imafc)')
        return
    mach, entry, segs, sy = elf_info(elf)
    add('riscv-elf', mach == 243, 'e_machine %d' % mach)
    KT, KT_END, RAM, RAM_END, PS = 0x40000020, 0x40200000, 0x4FF00000, 0x4FFA0000, 0x48000000
    add('entry-in-flash-window', KT <= entry < KT_END and entry == sy.get('_start'), hex(entry))
    loads = [x for x in segs if x[0] == 1]
    text = [x for x in loads if KT <= x[1] < 0x40400000]
    data = [x for x in loads if RAM <= x[1] < RAM_END and x[3] > 0]
    add('text-segment-vma-in-flash-window', bool(text) and all(x[1] + x[4] <= 0x40400000 for x in text), ', '.join('%#x+%#x' % (x[1], x[4]) for x in text))
    add('no-load-segment-outside-map', all(KT <= x[1] < 0x40400000 or RAM <= x[1] < RAM_END for x in loads), ', '.join('%#x' % x[1] for x in loads))
    ut = sy.get('__utext_start', 0)
    add('user-image-at-flash-0x40200000', ut == 0x40200000, hex(ut))
    if data:
        d0 = data[0]
        add('data-lma-in-flash-after-user-image', d0[2] >= sy['__utext_end'] and d0[2] < 0x40400000 and d0[1] != d0[2], 'vma %#x lma %#x filesz %d' % (d0[1], d0[2], d0[3]))
        add('data-lma-symbol-matches-segment', sy.get('__data_lma') == d0[2], hex(sy.get('__data_lma', 0)))
    else:
        add('data-section-empty-or-in-ram', sy.get('__data_start') == sy.get('__data_end'), 'no initialised data in this image')
    add('heap-and-stack-inside-ram', RAM <= sy['__stack_guard'] < sy['__stack_top'] <= sy['__heap_start'] < sy['__heap_end'] == RAM_END, '%#x..%#x heap %#x..%#x' % (sy['__stack_guard'], sy['__stack_top'], sy['__heap_start'], sy['__heap_end']))
    add('psram-window-symbols', sy.get('__psram_start') == PS and sy.get('__psram_end') == PS + (32 << 20), '%#x..%#x' % (sy.get('__psram_start', 0), sy.get('__psram_end', 0)))
    add('smp-handshake-symbols', all(k in sy for k in ('SMP_GO', 'SMP_SP', 'SMP_GUARD', 'secondary_main', 'fp_before_return')))
    add('kernel-text-fits-2MiB-window', sy['__ktext_end'] <= KT_END, '%d KiB used' % ((sy['__ktext_end'] - KT) // 1024))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--mode', default='all')
    ap.add_argument('--elf-dir', default=os.path.join(ROOT, 'out', 'rv32'))
    ap.add_argument('--qemu', default=os.environ.get('QEMU', os.path.expanduser('~/.local/qemu-riscv/bin/qemu-system-riscv32')))
    ap.add_argument('--timeout', type=int, default=120)
    ap.add_argument('--repeat-determinism', action='store_true', help='boot plain twice and require identical instruction counts')
    ap.add_argument('-v', '--verbose', action='store_true')
    a = ap.parse_args()
    modes = list(MODES) if a.mode == 'all' else a.mode.split(',')
    rep, numbers = Report(a.verbose), {}
    p4 = a.mode == 'all' or 'p4-image' in modes
    modes = [m for m in modes if m != 'p4-image']
    if p4:
        check_p4_image(rep, os.path.join(a.elf_dir, 'pomelo-rv32-p4.elf'))
    for mode in modes:
        tgt, cpu = MODES[mode]
        elf = os.path.join(a.elf_dir, 'pomelo-rv32-%s.elf' % tgt)
        if not os.path.exists(elf):
            rep.add(mode, 'elf-present', False, elf + ' (run build-rv32.sh --target %s)' % tgt)
            continue
        print('== %s: %s on -cpu %s' % (mode, os.path.basename(elf), cpu[:60] + '...'))
        out, rc, wall = run_qemu(a.qemu, elf, cpu, a.timeout, FACTS[mode]['harts'])
        numbers[mode] = {}
        if a.verbose:
            print(out)
        check_mode(mode, out, rc, wall, rep, numbers)
        if mode == 'plain' and a.repeat_determinism:
            out2, _, _ = run_qemu(a.qemu, elf, cpu, a.timeout)
            r1 = re.search(r'boot: first user task starts (\d+) instr', out)
            r2 = re.search(r'boot: first user task starts (\d+) instr', out2)
            rep.add(mode, 'deterministic-boot-instructions', bool(r1 and r2 and r1.group(1) == r2.group(1)), '%s vs %s' % (r1 and r1.group(1), r2 and r2.group(1)))
    npass = sum(1 for c in rep.cases if c[2])
    print()
    for mode in modes + (['p4-image'] if p4 else []):
        cs = [c for c in rep.cases if c[0] == mode]
        print('%-7s %3d/%3d passed   %s' % (mode, sum(1 for c in cs if c[2]), len(cs), {k: v for k, v in numbers.get(mode, {}).items() if k != 'info'}))
    if a.verbose or '-i' in sys.argv:
        for mode in modes:
            for l in numbers.get(mode, {}).get('info', []):
                print('  [%s] %s' % (mode, l))
    print('TOTAL: %d/%d cases passed' % (npass, len(rep.cases)))
    sys.exit(0 if npass == len(rep.cases) else 1)


main()
