/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* Graphics demo: draws directly into the frame buffer through /dev/fb0.
 *
 * Uses only the standard Linux fbdev interface (FBIOGET_VSCREENINFO, mmap) and
 * KDSETMODE, so the same binary runs on a Linux virtual console.
 *
 *   fbdemo [seconds]     animate for that long (default 6), then restore the text console
 */
#include <fcntl.h>
#include <linux/fb.h>
#include <linux/kd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static uint32_t *fb, *back;
static int W, H, stride;

static inline uint32_t rgb(int r, int g, int b) { return (uint32_t)r << 16 | (uint32_t)g << 8 | (uint32_t)b; }

static inline void blend(int x, int y, uint32_t c, int alpha)
{
    if (x < 0 || y < 0 || x >= W || y >= H)
        return;
    uint32_t d = back[y * W + x];
    int r = ((c >> 16 & 255) * alpha + (d >> 16 & 255) * (255 - alpha)) / 255;
    int g = ((c >> 8 & 255) * alpha + (d >> 8 & 255) * (255 - alpha)) / 255;
    int b = ((c & 255) * alpha + (d & 255) * (255 - alpha)) / 255;
    back[y * W + x] = rgb(r, g, b);
}

/* Rounded rectangle with a soft shadow underneath. */
static void panel(int x, int y, int w, int h, int radius, uint32_t colour, int alpha)
{
    for (int s = 1; s <= 10; s++)                             /* shadow: fading rings below and beside */
        for (int i = x - s; i < x + w + s; i++)
            for (int j = y + h; j < y + h + s; j++)
                if (j == y + h + s - 1 || i < x || i >= x + w)
                    blend(i, j + 2, 0, 12 - s);
    for (int j = 0; j < h; j++)
        for (int i = 0; i < w; i++) {
            int dx = i < radius ? radius - i : i >= w - radius ? i - (w - radius - 1) : 0;
            int dy = j < radius ? radius - j : j >= h - radius ? j - (h - radius - 1) : 0;
            if (dx * dx + dy * dy <= radius * radius)
                blend(x + i, y + j, colour, alpha);
        }
}

static void disc(int cx, int cy, int r, uint32_t colour, int alpha)
{
    for (int j = -r; j <= r; j++)
        for (int i = -r; i <= r; i++) {
            int d2 = i * i + j * j;
            if (d2 <= r * r)
                blend(cx + i, cy + j, colour, d2 > (r - 1) * (r - 1) ? alpha / 2 : alpha);
        }
}

static void frame(int t)
{
    /* Background: vertical gradient, dusk blue to warm orange. */
    for (int y = 0; y < H; y++) {
        int k = y * 255 / H;
        uint32_t c = rgb(28 + k * 200 / 255, 34 + k * 90 / 255, 72 + k * 10 / 255 - k * k / 900);
        for (int x = 0; x < W; x++)
            back[y * W + x] = c;
    }
    /* A "pomelo" rising and setting. */
    int sun_y = H / 2 + 60 - (t % 240 < 120 ? t % 240 : 240 - t % 240);
    for (int r = 110; r > 70; r -= 8)
        disc(W / 2, sun_y, r, rgb(255, 190, 90), 14);
    disc(W / 2, sun_y, 64, rgb(250, 170, 60), 255);

    /* Top bar and two translucent "windows" drifting across. */
    panel(0, 0, W, 34, 0, rgb(30, 32, 40), 200);
    disc(22, 17, 8, rgb(242, 160, 61), 255);
    int ax = 80 + (t * 2) % (W - 520), bx = W - 460 - (t * 3) % (W - 560);
    panel(ax, 110, 420, 280, 14, rgb(245, 246, 250), 215);
    panel(ax, 110, 420, 36, 14, rgb(225, 228, 236), 255);
    for (int i = 0; i < 3; i++)
        disc(ax + 22 + i * 22, 128, 6, i == 0 ? rgb(236, 95, 93) : i == 1 ? rgb(245, 191, 79) : rgb(98, 197, 84), 255);
    for (int i = 0; i < 6; i++)
        panel(ax + 24, 166 + i * 34, 372 - i * 40, 14, 6, rgb(190, 196, 210), 255);
    panel(bx, 330, 380, 300, 14, rgb(36, 39, 48), 225);
    for (int i = 0; i < 8; i++) {                         /* a little bar chart */
        int h = 40 + ((i * 53 + t * 5) % 160);
        panel(bx + 28 + i * 42, 600 - h, 28, h, 5, rgb(242 - i * 12, 160 + i * 6, 61 + i * 18), 255);
    }
    /* Dock. */
    panel(W / 2 - 230, H - 86, 460, 66, 20, rgb(250, 250, 252), 150);
    for (int i = 0; i < 6; i++)
        panel(W / 2 - 206 + i * 72, H - 76, 48, 48, 12,
              rgb(90 + i * 30, 140 + (i * 67) % 100, 230 - i * 28), 255);

    /* Present: copy the finished frame to the screen. */
    for (int y = 0; y < H; y++)
        memcpy((uint8_t *)fb + (size_t)y * stride, back + y * W, (size_t)W * 4);
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 6;
    int fd = open("/dev/fb0", O_RDWR);
    if (fd < 0) {
        perror("fbdemo: /dev/fb0");
        return 1;
    }
    struct fb_var_screeninfo var;
    struct fb_fix_screeninfo fix;
    if (ioctl(fd, FBIOGET_VSCREENINFO, &var) || ioctl(fd, FBIOGET_FSCREENINFO, &fix)) {
        perror("fbdemo: ioctl");
        return 1;
    }
    if (var.bits_per_pixel != 32) {
        fprintf(stderr, "fbdemo: need 32 bits per pixel, have %u\n", var.bits_per_pixel);
        return 1;
    }
    W = var.xres, H = var.yres, stride = fix.line_length;
    fb = mmap(NULL, fix.smem_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    back = malloc((size_t)W * H * 4);
    if (fb == MAP_FAILED || !back) {
        perror("fbdemo: mmap");
        return 1;
    }
    printf("fbdemo: %dx%d, %u bytes of frame buffer mapped at %p\n", W, H, fix.smem_len, (void *)fb);
    ioctl(0, KDSETMODE, KD_GRAPHICS);                     /* keep the text console off the screen */

    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int frames = 0;
    do {
        frame(frames++);
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (now.tv_sec - t0.tv_sec < seconds);

    ioctl(0, KDSETMODE, KD_TEXT);
    printf("fbdemo: %d frames in %d s (%.1f fps)\n", frames, seconds, frames / (double)seconds);
    return 0;
}
