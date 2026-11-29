/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* alsa-lib (the host's unmodified libasound.so.2, loaded with dlopen) talking to
 * the kernel's /dev/snd devices.  Booted by tools/audio-test.py with
 * `audio=<mode>`:
 *   alsalib-play     hw:0,0 stereo 48 kHz, then plughw:0,0 mono 8 kHz (plug converts), xrun recovery, mixer
 *   alsalib-capture  plughw:0,0 capture
 *   alsalib-near     hw:0,0 negotiated the way FFmpeg's `-f alsa` does it (set_*_near, sizes whose duration is not a whole
 *                    number of microseconds), then a 1 s tone */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include "test.h"

typedef struct snd_pcm snd_pcm_t;
typedef struct snd_mixer snd_mixer_t;
typedef struct snd_mixer_elem snd_mixer_elem_t;

static int (*snd_pcm_open)(snd_pcm_t **, const char *, int, int);
static int (*snd_pcm_close)(snd_pcm_t *);
static int (*snd_pcm_set_params)(snd_pcm_t *, int, int, unsigned, unsigned, int, unsigned);
static long (*snd_pcm_writei)(snd_pcm_t *, const void *, unsigned long);
static long (*snd_pcm_readi)(snd_pcm_t *, void *, unsigned long);
static int (*snd_pcm_drain)(snd_pcm_t *);
static int (*snd_pcm_drop)(snd_pcm_t *);
static int (*snd_pcm_prepare)(snd_pcm_t *);
static int (*snd_pcm_recover)(snd_pcm_t *, int, int);
static int (*snd_pcm_state)(snd_pcm_t *);
static long (*snd_pcm_avail)(snd_pcm_t *);
static const char *(*snd_strerror)(int);
static int (*snd_pcm_hw_params_malloc)(void **);
static int (*snd_pcm_hw_params_any)(snd_pcm_t *, void *);
static int (*snd_pcm_hw_params_set_access)(snd_pcm_t *, void *, int);
static int (*snd_pcm_hw_params_set_format)(snd_pcm_t *, void *, int);
static int (*snd_pcm_hw_params_set_rate_near)(snd_pcm_t *, void *, unsigned *, int *);
static int (*snd_pcm_hw_params_set_channels)(snd_pcm_t *, void *, unsigned);
static int (*snd_pcm_hw_params_set_buffer_size_near)(snd_pcm_t *, void *, unsigned long *);
static int (*snd_pcm_hw_params_set_period_size_near)(snd_pcm_t *, void *, unsigned long *, int *);
static int (*snd_pcm_hw_params)(snd_pcm_t *, void *);
static int (*snd_mixer_open)(snd_mixer_t **, int);
static int (*snd_mixer_close)(snd_mixer_t *);
static int (*snd_mixer_attach)(snd_mixer_t *, const char *);
static int (*snd_mixer_selem_register)(snd_mixer_t *, void *, void *);
static int (*snd_mixer_load)(snd_mixer_t *);
static snd_mixer_elem_t *(*snd_mixer_first_elem)(snd_mixer_t *);
static const char *(*snd_mixer_selem_get_name)(snd_mixer_elem_t *);
static int (*snd_mixer_selem_get_playback_volume_range)(snd_mixer_elem_t *, long *, long *);
static int (*snd_mixer_selem_set_playback_volume_all)(snd_mixer_elem_t *, long);
static int (*snd_mixer_selem_get_playback_volume)(snd_mixer_elem_t *, int, long *);
static snd_mixer_elem_t *(*snd_mixer_elem_next)(snd_mixer_elem_t *);
static int (*snd_mixer_selem_has_playback_volume)(snd_mixer_elem_t *);
static int (*snd_mixer_selem_has_capture_volume)(snd_mixer_elem_t *);
static int (*snd_mixer_selem_has_playback_switch)(snd_mixer_elem_t *);
static int (*snd_mixer_selem_has_capture_switch)(snd_mixer_elem_t *);
static int (*snd_mixer_selem_get_capture_volume_range)(snd_mixer_elem_t *, long *, long *);
static int (*snd_mixer_selem_get_playback_dB_range)(snd_mixer_elem_t *, long *, long *);
static int (*snd_mixer_selem_get_capture_dB_range)(snd_mixer_elem_t *, long *, long *);

#define LOAD(h, name) do { *(void **)&name = dlsym(h, #name); if (!name) { printf("t_alsa: missing %s\n", #name); return 1; } } while (0)

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static double mysin(double x)
{
    const double pi = 3.14159265358979323846;
    while (x > pi) x -= 2 * pi;
    while (x < -pi) x += 2 * pi;
    double term = x, sum = x;
    for (int n = 1; n < 10; n++) {
        term *= -x * x / ((2 * n) * (2 * n + 1));
        sum += term;
    }
    return sum;
}

#define FMT_S16 2
#define ACCESS_RW 3

/* Write `frames` frames in pieces; recover from xruns like a real player. */
static long play(snd_pcm_t *pcm, const int16_t *buf, long frames, int chans)
{
    long done = 0;
    while (done < frames) {
        long n = frames - done > 1500 ? 1500 : frames - done;
        long w = snd_pcm_writei(pcm, buf + done * chans, n);
        if (w < 0) {
            if (snd_pcm_recover(pcm, (int)w, 1) < 0)
                return -1;
            continue;
        }
        done += w;
    }
    return done;
}

static int16_t stereo[48000 * 2 * 2];
static int16_t mono[8000 * 2];

static int run_play(void)
{
    /* 1. hw: exactly what the hardware does */
    snd_pcm_t *pcm = NULL;
    int err = snd_pcm_open(&pcm, "hw:0,0", 0, 0);
    printf("t_alsa: snd_pcm_open(hw:0,0) = %d %s\n", err, err < 0 ? snd_strerror(err) : "");
    CHECK(err == 0);
    if (err < 0)
        return 1;
    err = snd_pcm_set_params(pcm, FMT_S16, ACCESS_RW, 2, 48000, 0, 250000);
    printf("t_alsa: set_params stereo 48000 = %d %s\n", err, err < 0 ? snd_strerror(err) : "");
    CHECK(err == 0);
    for (long i = 0; i < 96000; i++) {
        double t = (double)i / 48000;
        stereo[2 * i] = (int16_t)(12000 * mysin(2 * 3.14159265358979323846 * 440 * t));
        stereo[2 * i + 1] = (int16_t)(20000 * mysin(2 * 3.14159265358979323846 * 880 * t));
    }
    double t0 = now();
    long w = play(pcm, stereo, 96000, 2);
    CHECK(w == 96000);
    printf("t_alsa: hw playback state %d, avail %ld\n", snd_pcm_state(pcm), snd_pcm_avail(pcm));
    CHECK(snd_pcm_drain(pcm) == 0);
    double t = now() - t0;
    printf("t_alsa: hw 2 s tone took %.2f s\n", t);
    CHECK(t > 1.9 && t < 3.5);
    CHECK(snd_pcm_close(pcm) == 0);

    /* 2. plughw: mono 8 kHz, which the hardware cannot do; the plug layer converts */
    pcm = NULL;
    err = snd_pcm_open(&pcm, "plughw:0,0", 0, 0);
    CHECK(err == 0);
    if (err < 0) {
        printf("t_alsa: open plughw: %s\n", snd_strerror(err));
        return 1;
    }
    err = snd_pcm_set_params(pcm, FMT_S16, ACCESS_RW, 1, 8000, 1, 500000);
    printf("t_alsa: set_params plughw mono 8000 = %d %s\n", err, err < 0 ? snd_strerror(err) : "");
    CHECK(err == 0);
    for (long i = 0; i < 8000; i++)
        mono[i] = (int16_t)(12000 * mysin(2 * 3.14159265358979323846 * 440 * i / 8000));
    t0 = now();
    CHECK(play(pcm, mono, 8000, 1) == 8000);
    CHECK(snd_pcm_drain(pcm) == 0);
    printf("t_alsa: plughw 1 s of 8 kHz mono took %.2f s\n", now() - t0);
    CHECK(snd_pcm_close(pcm) == 0);

    /* 3. underrun: stop feeding, see XRUN, recover with prepare */
    err = snd_pcm_open(&pcm, "hw:0,0", 0, 0);
    CHECK(err == 0);
    CHECK(snd_pcm_set_params(pcm, FMT_S16, ACCESS_RW, 2, 48000, 0, 100000) == 0);
    memset(stereo, 0, 4800 * 4);                        /* silence: keeps the host's recording analysable */
    CHECK(snd_pcm_writei(pcm, stereo, 4800) == 4800);   /* fills the 100 ms buffer: starts */
    usleep(400000);
    long wx = snd_pcm_writei(pcm, stereo, 480);
    printf("t_alsa: write after a stall: %ld (%s), state %d\n", wx, wx < 0 ? snd_strerror((int)wx) : "ok", snd_pcm_state(pcm));
    CHECK(wx == -EPIPE);
    CHECK(snd_pcm_recover(pcm, -EPIPE, 1) == 0);
    CHECK(snd_pcm_writei(pcm, stereo, 480) == 480);
    CHECK(snd_pcm_drop(pcm) == 0);
    CHECK(snd_pcm_close(pcm) == 0);

    /* 4. the simple mixer: "Master" built from the kernel's control elements */
    snd_mixer_t *mx = NULL;
    CHECK(snd_mixer_open(&mx, 0) == 0);
    err = snd_mixer_attach(mx, "hw:0");
    CHECK(err == 0);
    CHECK(snd_mixer_selem_register(mx, NULL, NULL) == 0);
    CHECK(snd_mixer_load(mx) == 0);
    snd_mixer_elem_t *e = snd_mixer_first_elem(mx);
    CHECK(e != NULL);
    if (e) {
        long lo = -1, hi = -1;
        printf("t_alsa: first mixer element \"%s\"\n", snd_mixer_selem_get_name(e));
        CHECK(!strcmp(snd_mixer_selem_get_name(e), "Master"));
        /* raw codec steps now (like Linux), not percent */
        CHECK(snd_mixer_selem_get_playback_volume_range(e, &lo, &hi) == 0 && lo == 0 && hi > 0);
        long want = hi / 3;
        CHECK(snd_mixer_selem_set_playback_volume_all(e, want) == 0);
        long v = 0;
        CHECK(snd_mixer_selem_get_playback_volume(e, 0, &v) == 0 && v == want);
        int mixer = open("/dev/mixer", O_RDONLY);
        int oss = 0;
        long pct = (want * 100 + hi / 2) / hi;
        CHECK(mixer >= 0 && ioctl(mixer, 0x80044d00 /* SOUND_MIXER_READ_VOLUME */, &oss) == 0 && labs((oss & 255) - pct) <= 1);
        printf("t_alsa: alsa mixer set %ld/%ld, OSS mixer reads %d%% (want %ld)\n", want, hi, oss & 255, pct);
        close(mixer);
        snd_mixer_selem_set_playback_volume_all(e, hi);
        /* every element, as amixer lists them */
        int n = 0;
        for (snd_mixer_elem_t *x = snd_mixer_first_elem(mx); x; x = snd_mixer_elem_next(x), n++) {
            long l = 0, h = 0, dmin = 0, dmax = 0;
            int hasp = snd_mixer_selem_has_playback_volume(x), hasc = snd_mixer_selem_has_capture_volume(x);
            if (hasp)
                snd_mixer_selem_get_playback_volume_range(x, &l, &h);
            if (hasc)
                snd_mixer_selem_get_capture_volume_range(x, &l, &h);
            int db = hasp ? snd_mixer_selem_get_playback_dB_range(x, &dmin, &dmax) : hasc ? snd_mixer_selem_get_capture_dB_range(x, &dmin, &dmax) : -1;
            printf("t_alsa: mixer element \"%s\" vol %d/%d range %ld..%ld dB %s %.2f..%.2f sw %d/%d\n", snd_mixer_selem_get_name(x), hasp, hasc, l, h,
                   db == 0 ? "yes" : "no", dmin / 100.0, dmax / 100.0, snd_mixer_selem_has_playback_switch(x), snd_mixer_selem_has_capture_switch(x));
            if (hasp || hasc)
                CHECK(db == 0 && dmin < dmax);
        }
        CHECK(n == 2);   /* Master (playback) and Capture */
    }
    snd_mixer_close(mx);
    return 0;
}

static int run_capture(void)
{
    snd_pcm_t *pcm = NULL;
    int err = snd_pcm_open(&pcm, "plughw:0,0", 1, 0);
    printf("t_alsa: snd_pcm_open(plughw capture) = %d %s\n", err, err < 0 ? snd_strerror(err) : "");
    CHECK(err == 0);
    if (err < 0)
        return 1;
    CHECK(snd_pcm_set_params(pcm, FMT_S16, ACCESS_RW, 1, 16000, 1, 200000) == 0);
    static int16_t buf[16000];
    long got = 0;
    double t0 = now();
    while (got < 16000) {
        long r = snd_pcm_readi(pcm, buf + got, 16000 - got > 1000 ? 1000 : 16000 - got);
        if (r < 0) {
            if (snd_pcm_recover(pcm, (int)r, 1) < 0)
                break;
            continue;
        }
        got += r;
    }
    double t = now() - t0;
    int nz = 0;
    for (long i = 0; i < got; i++)
        nz += buf[i] != 0;
    printf("t_alsa: captured %ld mono frames at 16 kHz in %.2f s, %d non-zero samples\n", got, t, nz);
    CHECK(got == 16000 && t > 0.85 && t < 2.5 && nz == 0);
    CHECK(snd_pcm_close(pcm) == 0);
    return 0;
}

/* What FFmpeg's libavdevice/alsa.c does: fix access/format/rate/channels, ask for a buffer and a quarter of it as the
 * period ("near"), then snd_pcm_hw_params().  alsa-lib hands the kernel the time intervals it derived from those sizes,
 * rounded to whole microseconds (4000 frames at 48 kHz are 83333.33 us); the kernel used to refuse such requests (EINVAL). */
static int run_near(void)
{
    static const unsigned long sizes[][2] = { { 131072, 32768 }, { 48000, 4000 }, { 100000, 25000 }, { 8192, 2048 }, { 44100, 4410 } };
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        snd_pcm_t *pcm = NULL;
        void *hp = NULL;
        int err = snd_pcm_open(&pcm, "hw:0,0", 0, 0);
        CHECK(err == 0);
        if (err < 0)
            return 1;
        CHECK(snd_pcm_hw_params_malloc(&hp) == 0);
        unsigned rate = 48000;
        unsigned long buf = sizes[i][0], per = sizes[i][1];
        CHECK(snd_pcm_hw_params_any(pcm, hp) >= 0);
        CHECK(snd_pcm_hw_params_set_access(pcm, hp, ACCESS_RW) == 0);
        CHECK(snd_pcm_hw_params_set_format(pcm, hp, FMT_S16) == 0);
        CHECK(snd_pcm_hw_params_set_rate_near(pcm, hp, &rate, 0) == 0);
        CHECK(snd_pcm_hw_params_set_channels(pcm, hp, 2) == 0);
        CHECK(snd_pcm_hw_params_set_buffer_size_near(pcm, hp, &buf) == 0);
        CHECK(snd_pcm_hw_params_set_period_size_near(pcm, hp, &per, 0) == 0);
        err = snd_pcm_hw_params(pcm, hp);
        printf("t_alsa: near buffer %lu period %lu -> hw_params = %d %s (got buffer %lu period %lu)\n", sizes[i][0], sizes[i][1], err, err < 0 ? snd_strerror(err) : "", buf, per);
        CHECK(err == 0);
        if (err == 0 && i == sizeof sizes / sizeof sizes[0] - 1) {
            for (long k = 0; k < 48000; k++) {
                double t = (double)k / 48000;
                stereo[2 * k] = (int16_t)(12000 * mysin(2 * 3.14159265358979323846 * 440 * t));
                stereo[2 * k + 1] = (int16_t)(12000 * mysin(2 * 3.14159265358979323846 * 440 * t));
            }
            CHECK(play(pcm, stereo, 48000, 2) == 48000);
            CHECK(snd_pcm_drain(pcm) == 0);
        }
        CHECK(snd_pcm_close(pcm) == 0);
    }
    return 0;
}

int main(void)
{
    TEST_INIT("t_alsa");
    char cmdline[1024] = "";
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof cmdline - 1);
        cmdline[n > 0 ? n : 0] = 0;
        close(fd);
    }
    char *m = strstr(cmdline, "audio=");
    char mode[32] = "";
    if (m)
        sscanf(m + 6, "%31[^ \n]", mode);
    void *h = dlopen("libasound.so.2", RTLD_NOW);
    if (!h) {
        printf("t_alsa: cannot load libasound.so.2: %s\n", dlerror());
        return 1;
    }
    LOAD(h, snd_pcm_open); LOAD(h, snd_pcm_close); LOAD(h, snd_pcm_set_params); LOAD(h, snd_pcm_writei);
    LOAD(h, snd_pcm_readi); LOAD(h, snd_pcm_drain); LOAD(h, snd_pcm_drop); LOAD(h, snd_pcm_prepare);
    LOAD(h, snd_pcm_hw_params_malloc); LOAD(h, snd_pcm_hw_params_any); LOAD(h, snd_pcm_hw_params_set_access);
    LOAD(h, snd_pcm_hw_params_set_format); LOAD(h, snd_pcm_hw_params_set_rate_near); LOAD(h, snd_pcm_hw_params_set_channels);
    LOAD(h, snd_pcm_hw_params_set_buffer_size_near); LOAD(h, snd_pcm_hw_params_set_period_size_near); LOAD(h, snd_pcm_hw_params);
    LOAD(h, snd_pcm_recover); LOAD(h, snd_pcm_state); LOAD(h, snd_pcm_avail); LOAD(h, snd_strerror);
    LOAD(h, snd_mixer_open); LOAD(h, snd_mixer_close); LOAD(h, snd_mixer_attach); LOAD(h, snd_mixer_selem_register);
    LOAD(h, snd_mixer_load); LOAD(h, snd_mixer_first_elem); LOAD(h, snd_mixer_selem_get_name);
    LOAD(h, snd_mixer_selem_get_playback_volume_range); LOAD(h, snd_mixer_selem_set_playback_volume_all);
    LOAD(h, snd_mixer_selem_get_playback_volume);
    LOAD(h, snd_mixer_elem_next);
    LOAD(h, snd_mixer_selem_has_playback_volume);
    LOAD(h, snd_mixer_selem_has_capture_volume);
    LOAD(h, snd_mixer_selem_has_playback_switch);
    LOAD(h, snd_mixer_selem_has_capture_switch);
    LOAD(h, snd_mixer_selem_get_capture_volume_range);
    LOAD(h, snd_mixer_selem_get_playback_dB_range);
    LOAD(h, snd_mixer_selem_get_capture_dB_range);
    int rc;
    if (!strcmp(mode, "alsalib-play")) rc = run_play();
    else if (!strcmp(mode, "alsalib-capture")) rc = run_capture();
    else if (!strcmp(mode, "alsalib-near")) rc = run_near();
    else { printf("t_alsa: unknown mode %s\n", mode); return 1; }
    if (rc) return rc;
    TEST_DONE();
}
