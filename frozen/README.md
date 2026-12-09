# frozen

`run-arm64-tests.sh a53` expects `frozen/a53-atomics`: a static aarch64 Linux program that exercises glibc outline atomics
on a Cortex-A53. It is not shipped (it statically links glibc). Build it from the source in the repository:

    aarch64-linux-gnu-gcc -O2 -march=armv8-a -moutline-atomics -static -pthread \
        pomelo/tools/arm64-a53/a53-atomics.c -o frozen/a53-atomics

`pomelo/tools/arm64-a53-test.py` builds it the same way when it is missing (it expects the compiler at
`~/.local/aarch64-root/wrap/aarch64-linux-gnu-gcc`; edit the path for your setup).
