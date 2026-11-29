/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/*
 * t_spi: /dev/spidevB.C against the software controller (spi.selftest=1|acpi): unmodified spidev
 * ioctls (mode, bits, speed, SPI_IOC_MESSAGE), read/write, and hostile arguments.
 * cs0 echoes MOSI to MISO, cs1 is a mode-3 memory device (0x9f: id, 0x03 a: read, 0x02 a d: write).
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <linux/spi/spidev.h>
#include "test.h"

static int open_dev(const char *n, int flags)
{
    return open(n, flags);
}

int main(void)
{
    TEST_INIT("t_spi");
    int e = open_dev("/dev/spidev0.0", O_RDWR), m = open_dev("/dev/spidev0.1", O_RDWR);
    if (e < 0 || m < 0) { printf("t_spi: no spidev nodes (no spi.selftest=1?)\n"); return 0; }
    uint8_t mode = 0xee, bits = 0;
    uint32_t hz = 0;
    CHECK(ioctl(e, SPI_IOC_RD_MODE, &mode) == 0 && mode == 0);
    CHECK(ioctl(m, SPI_IOC_RD_MODE, &mode) == 0 && mode == 3);
    CHECK(ioctl(m, SPI_IOC_RD_BITS_PER_WORD, &bits) == 0 && bits == 8);
    CHECK(ioctl(m, SPI_IOC_RD_MAX_SPEED_HZ, &hz) == 0 && hz == 2000000);
    mode = SPI_MODE_1;
    CHECK(ioctl(e, SPI_IOC_WR_MODE, &mode) == 0);
    uint8_t rd = 0xee;
    CHECK(ioctl(e, SPI_IOC_RD_MODE, &rd) == 0 && rd == SPI_MODE_1);
    mode = 0x80;  /* a bit the controller cannot do */
    CHECK(ioctl(e, SPI_IOC_WR_MODE, &mode) == -1 && errno == EINVAL);
    mode = SPI_MODE_0;
    CHECK(ioctl(e, SPI_IOC_WR_MODE, &mode) == 0);
    bits = 3;
    CHECK(ioctl(e, SPI_IOC_WR_BITS_PER_WORD, &bits) == -1 && errno == EINVAL);
    bits = 8;
    CHECK(ioctl(e, SPI_IOC_WR_BITS_PER_WORD, &bits) == 0);
    hz = 500000;
    CHECK(ioctl(e, SPI_IOC_WR_MAX_SPEED_HZ, &hz) == 0);
    hz = 0;
    CHECK(ioctl(e, SPI_IOC_RD_MAX_SPEED_HZ, &hz) == 0 && hz == 500000);

    /* full duplex on the echo device */
    uint8_t tx[16], rx[16];
    for (int i = 0; i < 16; i++) tx[i] = i * 11 + 1;
    memset(rx, 0, sizeof rx);
    struct spi_ioc_transfer t = { .tx_buf = (uintptr_t)tx, .rx_buf = (uintptr_t)rx, .len = 16 };
    CHECK(ioctl(e, SPI_IOC_MESSAGE(1), &t) == 16);
    CHECK(memcmp(tx, rx, 16) == 0);
    /* write() / read() */
    CHECK(write(e, tx, 5) == 5);
    CHECK(read(e, rx, 5) == 5);

    /* memory device: id, write, read back (two transfers in one message) */
    uint8_t cmd = 0x9f, id[3] = {0};
    struct spi_ioc_transfer ti[2] = { { .tx_buf = (uintptr_t)&cmd, .len = 1 }, { .rx_buf = (uintptr_t)id, .len = 3 } };
    CHECK(ioctl(m, SPI_IOC_MESSAGE(2), ti) == 4);
    CHECK(id[0] == 0x4d && id[1] == 0x4c && id[2] == 0x01);
    uint8_t w[4] = { 0x02, 0x20, 0xc3, 0x3c };
    CHECK(write(m, w, 4) == 4);
    uint8_t rc[2] = { 0x03, 0x20 }, back[2] = {0};
    struct spi_ioc_transfer tr[2] = { { .tx_buf = (uintptr_t)rc, .len = 2 }, { .rx_buf = (uintptr_t)back, .len = 2 } };
    CHECK(ioctl(m, SPI_IOC_MESSAGE(2), tr) == 4);
    CHECK(back[0] == 0xc3 && back[1] == 0x3c);

    /* hostile */
    struct spi_ioc_transfer bad = { .tx_buf = 0x10, .rx_buf = 0, .len = 8 };
    CHECK(ioctl(e, SPI_IOC_MESSAGE(1), &bad) == -1 && errno == EFAULT);
    struct spi_ioc_transfer big = { .tx_buf = (uintptr_t)tx, .len = 5000 };
    CHECK(ioctl(e, SPI_IOC_MESSAGE(1), &big) == -1 && (errno == EMSGSIZE || errno == EFAULT));
    struct spi_ioc_transfer quad = { .tx_buf = (uintptr_t)tx, .len = 4, .tx_nbits = 4 };
    CHECK(ioctl(e, SPI_IOC_MESSAGE(1), &quad) == -1 && errno == EINVAL);
    struct spi_ioc_transfer odd = { .tx_buf = (uintptr_t)tx, .len = 3, .bits_per_word = 16 };
    CHECK(ioctl(e, SPI_IOC_MESSAGE(1), &odd) == -1 && errno == EINVAL);
    struct spi_ioc_transfer slow = { .tx_buf = (uintptr_t)tx, .len = 3, .speed_hz = 10 };
    CHECK(ioctl(e, SPI_IOC_MESSAGE(1), &slow) == -1 && errno == EINVAL);
    CHECK(ioctl(e, SPI_IOC_MESSAGE(0), NULL) == 0);
    CHECK(ioctl(e, SPI_IOC_RD_MODE, (void *)8) == -1 && errno == EFAULT);
    CHECK(ioctl(e, 0x12345678, &t) == -1);
    { static uint8_t huge[9000]; ssize_t n = read(e, huge, sizeof huge); CHECK(n == -1 || n == (ssize_t)sizeof huge); }
    CHECK(open("/dev/spidev0.2", O_RDWR) < 0);

    if (t_failures) { printf("t_spi: %d FAILED\n", t_failures); return 1; }
    printf("t_spi: ok\n");
    return 0;
}
