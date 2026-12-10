# Pressure stall information

`/proc/pressure/cpu` has the format of Linux's PSI: `some avg10= avg60= avg300= total=` (percent; total in
microseconds) and a `full` line that stays 0 (a CPU has no "full" stall).  "some" is the share of time at least one
runnable thread was waiting for a CPU.  It is sampled on the timer tick (`pomelo/src/task/psi.rs`): the time since the
previous tick is charged to what the run queue looked like at that tick, so totals are statistical.  The averages update
every 2 seconds.

There is deliberately no `memory` or `io` file: the kernel does not reclaim or swap (no memory stall exists) and disk I/O
is polled by the drivers (no thread blocks on it), so any number there would be invented.  If reclaim or blocking I/O is
added, they can be added with real stall points.

Checked on QEMU/KVM: idle 0; 8 busy threads on 2 and 4 CPUs: the total grows by about 1 s per second (7.0 s after the
first 7 s) and avg10 reaches 72 after 14 s; half as many threads as CPUs: 0 throughout; after the load stops the total
stops growing and avg10 decays.  Not tested: real hardware.
