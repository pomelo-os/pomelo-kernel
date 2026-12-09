# initramfs

The x86_64 kernel embeds an initramfs with `include_bytes!` (`pomelo/src/main.rs`, path `pomelo/build/initramfs.cpio`).
This repository does **not** ship one: the one used during development contained third-party GPL/LGPL binaries
(BusyBox, glibc, ALSA), which are not redistributed here.

Provide your own newc-format cpio archive as `initramfs/initramfs.cpio`; `build-kernel.sh` copies it, together with
`font8x16.bin`, into `pomelo/build/`. It needs an `/init` executable. A minimal one can be built from any static
`/init` binary, for example:

    mkdir root && cp /path/to/static-init root/init
    ( cd root && echo init | cpio -o -H newc ) > initramfs/initramfs.cpio

If you build an initramfs from distribution packages (BusyBox, glibc, ...), you are responsible for the source-offer
obligations of those licenses when you redistribute the result.

The arm64 kernel does not use this directory; its initramfs is built by `pomelo/tools/arm64-initramfs.sh`.
