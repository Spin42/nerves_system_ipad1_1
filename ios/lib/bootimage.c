/* SPDX-License-Identifier: GPL-2.0-only */
#include "bootimage.h"

unsigned long long boot_image_offset(const char *blocks)
{
    unsigned long long block = 0;
    if (!blocks || !*blocks)
        return 0;
    for (; *blocks; ++blocks) {
        if (*blocks < '0' || *blocks > '9' || block > 4000000)
            return 0;
        block = block * 10 + (unsigned)(*blocks - '0');
    }
    return block * 512;
}

unsigned long boot_image_length(const unsigned char header[BOOT_IMAGE_HEADER])
{
    static const unsigned char magic[8] = {'N', 'I', 'P', 'B', 1, 0, 0, 0};
    unsigned long length;
    for (int i = 0; i < 8; ++i)
        if (header[i] != magic[i])
            return 0;
    length = header[8] | header[9] << 8 | header[10] << 16 | (unsigned long)header[11] << 24;
    return length && length <= BOOT_IMAGE_MAX - BOOT_IMAGE_HEADER ? length : 0;
}

int boot_image_digest_matches(const unsigned char header[BOOT_IMAGE_HEADER], const unsigned char digest[32])
{
    int different = 0;
    for (int i = 0; i < 32; ++i)
        different |= header[12 + i] ^ digest[i];
    return !different;
}
