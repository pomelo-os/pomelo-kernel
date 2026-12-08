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
Usage: rv32-test.py [--mode plain|smepmp|aext|imafc|all] [--elf-dir DIR] [--qemu PATH] [-v]
"""
import argparse, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
BASE_CPU = 'a=false,f=false,d=false,zawrs=false,zfa=false,zfh=false,zfhmin=false,zcf=false,zcd=false,zve32f=false,mmu=false,c=true'
MODES = {
    'plain': ('riscv32imc', 'rv32,' + BASE_CPU),
    'smepmp': ('riscv32imc', 'rv32,' + BASE_CPU + ',smepmp=true'),
    'aext': ('riscv32imac', 'rv32,a=true,f=false,d=false,zfa=false,zfh=false,zfhmin=false,zcf=false,zcd=false,zve32f=false,mmu=false,c=true'),
    'imafc': ('riscv32imafc', 'rv32,a=true,f=true,d=false,zfh=false,zfhmin=false,zcd=false,zve32f=false,mmu=false,c=true'),
}
KTESTS = ['heap', 'pmp-budget', 'pmp-merge', 'pmp-wx', 'pmp-locked', 'preempt', 'waitqueue-wake', 'waitqueue-timeout']
TESTS_COMMON = [
    'syscall-edge', 'preempt-user', 'pmp-oob-read', 'pmp-null-read', 'pmp-oob-write', 'pmp-mmio-write', 'stack-overflow-guard', 'stack-canary',
    'wx-exec-data', 'wx-write-text', 'illegal-instruction', 'syscall-fuzz-600', 'syscall-fuzz-600-b', 'audit-ring', 'heap-exhaustion-task',
    'pmp-region-budget', 'heap-exhaustion-kernel', 'fork-bomb-limit', 'ipc-pipe-mq', 'pipe-anonymous', 'ramfs-roundtrip', 'credentials',
    'audit-ring-2', 'rng', 'sleep',
]
BOOT_BUDGET_INSTR = 100_000   # instructions from rust_main to the first user instruction (measured ~14k incl. console banner)


def run_qemu(qemu, elf, cpu, timeout):
    cmd = [qemu, '-M', 'virt', '-bios', 'none', '-kernel', elf, '-nographic', '-m', '4M', '-smp', '1', '-cpu', cpu,
           '-icount', 'shift=0,sleep=off', '-monitor', 'none']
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
    m = re.search(r'^Pomelo rv32 [\d.]+ \[(\S+)\] hart (\d+) (A-ext|no-A) RAM heap (\d+) KiB, PMP (\d+) entries granule (\d+), Smepmp (on \(MML\)|absent)', out, re.M)
    add('boot-banner', bool(m), m.group(0)[:100] if m else out[:200].replace('\n', ' | '))
    if m:
        add('isa-matches-mode', (m.group(3) == 'A-ext') == (mode in ('aext', 'imafc')), m.group(3))
        add('smepmp-detected', (m.group(7) != 'absent') == smep, m.group(7))
        add('pmp-16-entries', m.group(5) == '16')
    add('no-kernel-panic', 'KERNEL PANIC' not in out)
    for k in KTESTS:
        r = re.search(r'^ktest %s: (ok|FAIL)(.*)$' % re.escape(k), out, re.M)
        add('ktest-' + k, bool(r) and r.group(1) == 'ok', r.group(2).strip() if r else 'missing')
    add('ktest-summary', 'ktest summary: PASS' in out)
    tests = TESTS_COMMON + ['ktext-hidden-from-U' if smep else 'ktext-readable-from-U']
    for t in tests:
        r = re.search(r'^TEST %s: (PASS|FAIL)(.*)$' % re.escape(t), out, re.M)
        add(t, bool(r) and r.group(1) == 'PASS', r.group(2).strip() if r else 'missing')
    # timer preemption: two tasks that never yield must interleave on the console
    r = re.search(r'^preempt: ([AB]+)$', out, re.M)
    s = r.group(1) if r else ''
    flips = sum(1 for a, b in zip(s, s[1:]) if a != b)
    add('timer-preemption-interleave', 'A' in s and 'B' in s and flips >= 3, 'output "%s", %d alternations' % (s, flips))
    r = re.search(r'^boot: first user task starts (\d+) instructions / (\d+) us', out, re.M)
    if r:
        numbers[mode]['boot_instr'], numbers[mode]['boot_us'] = int(r.group(1)), int(r.group(2))
    add('boot-time-to-first-user-task', bool(r) and int(r.group(1)) < BOOT_BUDGET_INSTR, '%s instructions' % (r.group(1) if r else '?'))
    r = re.search(r'^bench ctxswitch-kernel: (\d+) instructions/switch', out, re.M)
    if r:
        numbers[mode]['ctx_kernel'] = int(r.group(1))
    add('bench-ctxswitch-kernel', bool(r), r.group(0) if r else '')
    r = re.search(r'^bench ctxswitch-user: (\d+) instructions/switch', out, re.M)
    if r:
        numbers[mode]['ctx_user'] = int(r.group(1))
    add('bench-ctxswitch-user', bool(r), r.group(0)[:60] if r else '')
    r = re.search(r'^RESULT: (\d+) passed, (\d+) failed', out, re.M)
    add('driver-result', bool(r) and r.group(2) == '0', r.group(0) if r else 'missing')
    # the kernel survived every fault/exhaustion test iff the driver (a task) got to the end and powered the machine off cleanly
    add('kernel-survived-and-poweroff-clean', rc == 0 and 'init exited with status 0' in out, 'qemu rc=%s, %.1fs wall' % (rc, wall))
    for key in ('fuzz', 'heap', 'bomb', 'region', 'wx'):
        for line in re.findall(r'^(%s:.*)$' % key, out, re.M):
            numbers[mode].setdefault('info', []).append(line)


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
    for mode in modes:
        tgt, cpu = MODES[mode]
        elf = os.path.join(a.elf_dir, 'pomelo-rv32-%s.elf' % tgt)
        if not os.path.exists(elf):
            rep.add(mode, 'elf-present', False, elf + ' (run build-rv32.sh --target %s)' % tgt)
            continue
        print('== %s: %s on -cpu %s' % (mode, os.path.basename(elf), cpu[:60] + '...'))
        out, rc, wall = run_qemu(a.qemu, elf, cpu, a.timeout)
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
    for mode in modes:
        cs = [c for c in rep.cases if c[0] == mode]
        print('%-7s %3d/%3d passed   %s' % (mode, sum(1 for c in cs if c[2]), len(cs), {k: v for k, v in numbers.get(mode, {}).items() if k != 'info'}))
    if a.verbose or '-i' in sys.argv:
        for mode in modes:
            for l in numbers.get(mode, {}).get('info', []):
                print('  [%s] %s' % (mode, l))
    print('TOTAL: %d/%d cases passed' % (npass, len(rep.cases)))
    sys.exit(0 if npass == len(rep.cases) else 1)


main()
