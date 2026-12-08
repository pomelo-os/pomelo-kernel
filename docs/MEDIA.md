# Media decoding: `jpeg-dec` and `h264-dec`

Two standalone `no_std`, **no-alloc**, `#![forbid(unsafe_code)]`, **integer-only** crates (no F extension needed, so they also
run on C3-class RV32IMC). No dependencies. Both parse untrusted data. Built for `riscv32imc/imac/imafc`, `aarch64`, `x86_64`
by `tools/cross-check.sh jpeg-dec h264-dec` (10/10 cells OK, dev and release).

STATUS IN ONE LINE: jpeg-dec is verified against an independent float reference and real JFIF files; h264-dec is verified only
against a test encoder written by the same author (bit-exact), NOT against the JVT conformance suite or any third-party
encoder (none was available on the build host: no ffmpeg/x264/gst H.264/openh264/PIL/ImageMagick/cjpeg). Treat h264-dec as
"implements the standard as understood by its author, internally consistent, robust against malformed input", not as
"conformant". Real-world streams are untested.

## jpeg-dec

Baseline sequential JPEG (SOF0, and SOF1 if 8-bit Huffman), 1 or 3 components, 4:4:4 / 4:2:0 / 4:2:2 / 4:4:0, restart markers
(DRI/RSTn), any APPn/COM skipped (JFIF, EXIF), up to 2 DC + 2 AC Huffman tables, 4 quantisation tables (8 or 16 bit entries).
Rejected with a distinct `Error`: progressive (`Progressive`), arithmetic (`Arithmetic`), lossless, 12 bit, DNL, CMYK/2/4
components, non-interleaved multi-scan baseline, sampling other than the four above, dimensions 0 or > `MAX_DIM` (16384),
missing tables. Progressive was **not** implemented (explicitly rejected).

```rust
let mut d = jpeg_dec::Decoder::new(bytes)?;           // parses up to SOS, no allocation, bytes stay borrowed
let i = d.info();                                    // width, height, components, luma_sampling, restart_interval
let mut row = [0u8; ...];                            // d.row_buffer_len(fmt) = width * bpp * (8 or 16)
loop { match d.next_rows(PixelFormat::Rgb565, &mut row)? { 0 => break, n => /* n pixel rows, packed */ } }
d.decode_to(fmt, &mut whole_image)?;                 // convenience for a full-size buffer
```
Formats: `Gray8`, `Rgb565` (little-endian u16), `Rgb888`. After an error the decoder is poisoned and repeats the error.

Memory (no heap): `size_of::<Decoder>()` = 6344 bytes (independent of image size) + about 1 KiB stack in `next_rows`
(worst single frame 928 B, see below) + caller row buffer `width * bpp * mcu_height` (16 rows for 4:2:0, 8 otherwise).
1080p RGB565 4:2:0: 61 440 byte row buffer. Work is bounded by the input: all loops advance over the input or have constant
bounds; consuming entropy bits past the end of data or into a marker is an error (a tiny file claiming 16384x16384 stops at the
first MCU).

Numerics: IDCT is libjpeg "islow" (LLM, 13-bit constants) with wrapping arithmetic for coefficient values no encoder can
produce (garbage pixels, never a panic). Chroma upsampling is replication (libjpeg's default "fancy" triangle filter is not
implemented, so 4:2:0 edge pixels differ slightly from libjpeg). YCbCr->RGB uses 16-bit fixed point (libjpeg constants).
Measured: IDCT max |integer - float IDCT| = 1 level over 200 000 random blocks; end-to-end RGB888 vs the float reference
(float IDCT + float colour conversion of the same quantised coefficients) max 3 levels over 945 stream variants and a 1080p
image; PSNR vs the source >= 51.0 dB for q=0 4:4:4. Real JFIF 4:2:0 files found on the host (1200x698) decode and look correct
(viewed); no numeric comparison against libjpeg was done (libjpeg.so present but no headers/tools).

## h264-dec

H.264/AVC Constrained Baseline/Baseline subset: CAVLC, I and P slices, I4x4 / I16x16 / I_PCM, all P partition shapes and
sub-partitions, quarter-pel luma (6-tap) and eighth-pel chroma MC with unrestricted MVs, multiple reference frames (sliding
window, `num_ref_frames` <= 16), short-term list reordering, multiple slices per picture, mb_qp_delta, constrained_intra_pred,
frame cropping, deblocking (idc 0/1/2 with offsets), 4:2:0 8 bit, frame pictures. Input: Annex B (`AnnexB` iterator,
`decode_annexb`) or AVCC (`decode_avcc_config` + `decode_avcc_sample`) or single NALs (`decode_nal`).
Also accepted at parse level: profiles 66/77/88 and High-family SPS syntax (4:2:0, 8 bit, no scaling matrices).

**Rejected cleanly** (`Error::Unsupported("...")`): CABAC, B slices, SP/SI, interlace/PAFF/MBAFF, FMO (slice groups), ASO
(slice starting before the next expected MB), redundant slices, data partitioning (NAL 2-4), weighted prediction, 8x8
transform / scaling matrices / lossless / bit depth > 8 / 4:2:2/4:4:4, MMCO and long-term references, gaps_in_frame_num,
SPS/PPS ids >= `MAX_PARAM_SETS` (8), pictures > `MAX_MBS` (36864 MBs) or > 256 MBs per side. Missing slices of a picture
(first_mb > expected) are `Invalid`; the incomplete picture is dropped when the next picture starts (`stats.dropped_incomplete`).
**Output order is decode order** (no B frames; POC is parsed and ignored). **Stage 2 (CABAC / Main profile / B frames) was NOT
started.**

```rust
let info = h264_dec::probe_sps(sps_nal)?;                       // dims, num_ref_frames, crop
let mut ws = vec_or_static![0u8; info.workspace_size()];        // = workspace_size(mbw, mbh, num_ref_frames)
let mut d = h264_dec::Decoder::new(&mut ws);
d.decode_annexb(data, &mut |f: &Frame| { f.copy_i420(&mut out)?; /* or use f.y, f.u, f.v, strides */ })?;
```
Frames are delivered through the callback as soon as the last MB of a picture is decoded; the `Frame` borrows the workspace
(valid only inside the callback). `copy_i420` crops and packs into a caller buffer (`f.i420_size()` bytes).

Memory (exact, no heap): `workspace_size(mbw, mbh, nref) = (nref + 1) * mbw*mbh*384 + mbw*mbh*119` bytes.
Examples: 320x240 (300 MB), 2 refs = 0.38 MB; 640x480, 2 refs = 1.52 MB; 1280x720 (3600 MB), 4 refs = 7.1 MB;
1920x1080 (8160 MB), 4 refs = 16.9 MB. Plus `size_of::<Decoder>()` = 1328 B and stack: the biggest frames are `decode_nal`
2.6 KB (holds the slice context with the interpolation scratch), `finish_mb` 2.0 KB; worst call chain is estimated at ~6 KB
(sum of the deepest chain's frames; not measured dynamically). A too small workspace gives `WorkspaceTooSmall` before anything
is touched; the 119 bytes/MB are nz counts, intra modes, MVs, refs, qp, deblock parameters of the current picture.

Hard limits and security measures (both crates): every size/offset is bounds-checked or comes from fixed-size arrays; no
recursion; no unbounded loop (Exp-Golomb <= 32 bits, skip runs <= remaining MBs, reorder ops <= active refs, NAL scan advances);
reading past the end yields zero bits + an overrun flag that turns into `Truncated`; MV / level arithmetic wraps instead of
panicking; reference coordinates are clamped; `overflow-checks = true` in the crates' release profile.

## What is verified, and how

| item | method | result |
|---|---|---|
| jpeg-dec round trip | own baseline encoder in `tests/common` (float FDCT, flat and 16-bit-code skewed Huffman tables, restarts, 4 samplings, gray, odd sizes, JFIF/EXIF/COM junk) vs float reference decode | 945 variants + 1080p, max diff 3 |
| jpeg-dec streaming | row-buffer decode == full decode, RGB565 == packed RGB888, 1080p with 61 440 B buffer | pass |
| h264 CAVLC tables | prefix-free, Kraft completeness (all total_zeros / run_before complete except the spec's one unused code), LUT == linear search for all 65536 peeks | pass; **found and fixed 2 transcription errors** in coeff_token nC 4-7 |
| h264 pixel exactness | test encoder (I_PCM, I16 x4 modes, I4 x9 modes, chroma x4 modes, P_Skip, 16x16/16x8/8x16/8x8 + sub-partitions, random quarter-pel MVs incl. far outside the picture, 1-5 refs, reordering with frame_num wrap, multi-slice, constrained intra, qp deltas, escape-size levels, deblocking with random offsets/idc 2) with its own per-sample spec-literal prediction/interpolation/deblocking | 960 streams / 19 200 frames bit-exact (+ 30 intra and 40x12 inter frames), found 1 bug **in the encoder** (x264-style VL formula), none in the decoder |
| robustness | seeded fuzz, see counts in the report; zero heap allocations inside the decoders (counting global allocator), dev profile (debug assertions + overflow checks) also run | no panic / hang |

NOT verified: the shared CAVLC tables against the standard text (self-consistency + completeness only; a swap of two codes of
equal length would go unnoticed), bitstreams from real encoders (x264, hardware), JVT conformance streams, SEI/VUI handling
(skipped), deblocking against a reference decoder (only against our own second implementation), long streams (frame_num wrap
tested with MaxFrameNum 16 only), MMCO streams (rejected).

## Performance (measured instruction counts, estimated time)

Host (x86-64, this machine, release): jpeg-dec 11.8 ns/pixel (1080p 4:2:0 RGB565 = 25 ms); h264-dec 3.9 us/MB sparse /
7.0 us/MB dense = 858 / 470 fps at 320x240, 208 / 121 fps at 640x480 (synthetic encoder content, random modes; NOT camera
content, "sparse" = 55% skip + sparse residual, "dense" = 10% skip + dense random residual).

Instructions on RV32IMC (opt-level 2, overflow checks on, compressed instructions) counted by `tools/rv32-bench` -- a small
RV32IMC interpreter written for this because **QEMU riscv32 is not installed on this host** (so not QEMU `-icount`).
"model cycles" = instr + taken-branches + jumps + loads + 3*mul + 20*div (crude in-order model, no cache/PSRAM stalls, no
branch predictor). Wall-clock numbers are ESTIMATES at 360 MHz with that model; no real board, no SIMD, no accelerator.

| workload | instr / unit | model cycles | per MB or pixel | est. @360 MHz |
|---|---|---|---|---|
| H.264 320x240 P, sparse | 11.05 M | 14.5 M | 36.8 k instr/MB, 48 k cyc/MB | 40 ms = ~25 fps |
| H.264 320x240 P, dense | 17.9 M | 23.4 M | 59.6 k / 78 k | 65 ms = ~15 fps |
| H.264 640x480 P, sparse | 44.8 M | 59.1 M | 37.3 k / 49 k | 164 ms = ~6 fps |
| H.264 640x480 P, dense | 70.4 M | 92.5 M | 58.7 k / 77 k | 257 ms = ~4 fps |
| H.264 I frame 320x240 (sparse/dense) | 10.8 M / 13.3 M | 13.8 M / 17.2 M | | 38 / 48 ms |
| JPEG 320x240 4:2:0 -> RGB565 | 12.5 M | 16.3 M | 162 instr/pixel | 45 ms = 22 fps |
| JPEG 640x480 | 49.0 M | 64.2 M | | 178 ms |
| JPEG 1920x1080 | 330 M | 433 M | 159 instr/pixel | 1.2 s |

Conclusions (estimates): software H.264 on one 360 MHz core with no SIMD gives roughly QVGA at ~15-25 fps, CIF (396 MB)
~15-20 fps, VGA only ~4-6 fps; real-time 30 fps is not reachable beyond ~QVGA without optimisation (the hot spots are MC
interpolation, deblocking and memcpy of small rows; the second HP core could take a pipeline stage but that is not
implemented). PSRAM latency/bandwidth would add to these figures (a 320x240 frame is 115 KB, larger than L1). Software JPEG
is only sensible for thumbnails / C3-class parts. To my memory the ESP32-P4 has a hardware JPEG codec and an H.264
*encoder* only (no H.264 decoder): UNVERIFIED, no datasheet access here.

Code size (riscv32imc, `tools/footprint.sh`, one object per crate before gc-sections): jpeg-dec 10.3 KB text (o2) / 8.2 KB
(os); h264-dec 57.7 KB (o2) / 38.1 KB (os); both 0 B static data/bss. Stack frames: `tools/stack-frames.sh`.

## Tools / tests
`cargo test --release` in each crate (jpeg-dec: 14 tests; h264-dec: 15 tests); `FUZZ_SCALE=n` multiplies the fuzz counts;
`BENCH_OUT=dir cargo test --release --test bench -- --nocapture` writes the benchmark streams; `tools/rv32-bench/run.sh
<h264|jpeg> <file>` runs one on the simulated core with a per-function profile.
