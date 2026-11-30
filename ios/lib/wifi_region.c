/* SPDX-License-Identifier: GPL-2.0-only */
#include "wifi_region.h"
#include "uboot_env.h"

static void put32(unsigned char *p, unsigned long v)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (unsigned char)(v >> (8 * i));
}

static unsigned long le32(const unsigned char *p)
{
    return p[0] | p[1] << 8 | p[2] << 16 | (unsigned long)p[3] << 24;
}

unsigned long wifi_region_build(unsigned char *region, unsigned long room, const struct wifi_file *files,
                                unsigned count)
{
    unsigned long at = 16;
    if (!count || count > WIFI_REGION_FILES || room < 16)
        return 0;
    for (unsigned i = 0; i < count; ++i) {
        unsigned long n = 0, padded = (files[i].length + 3) & ~3UL;
        while (files[i].name[n])
            ++n;
        if (!n || n >= WIFI_REGION_NAME || files[i].length > room || room - at < WIFI_REGION_NAME + 4 + padded)
            return 0;
        for (unsigned long k = 0; k < WIFI_REGION_NAME; ++k)
            region[at + k] = k < n ? (unsigned char)files[i].name[k] : 0;
        at += WIFI_REGION_NAME;
        put32(region + at, files[i].length);
        at += 4;
        for (unsigned long k = 0; k < padded; ++k)
            region[at + k] = k < files[i].length ? files[i].data[k] : 0;
        at += padded;
    }
    region[0] = 'N';
    region[1] = 'W';
    region[2] = 'F';
    region[3] = '1';
    put32(region + 4, count);
    put32(region + 8, at);
    put32(region + 12, uboot_env_crc32(region + 16, at - 16));
    return at;
}

unsigned long wifi_region_used(const unsigned char *region, unsigned long size)
{
    unsigned long count, used, at = 16;
    if (size < 16 || region[0] != 'N' || region[1] != 'W' || region[2] != 'F' || region[3] != '1')
        return 0;
    count = le32(region + 4);
    used = le32(region + 8);
    if (!count || count > WIFI_REGION_FILES || used < 16 || used > size ||
        uboot_env_crc32(region + 16, used - 16) != le32(region + 12))
        return 0;
    for (unsigned long i = 0; i < count; ++i) {
        unsigned long length;
        if (used - at < WIFI_REGION_NAME + 4 || !region[at] || region[at + WIFI_REGION_NAME - 1])
            return 0;
        length = le32(region + at + WIFI_REGION_NAME);
        at += WIFI_REGION_NAME + 4;
        if (length > used - at || ((length + 3) & ~3UL) > used - at)
            return 0;
        at += (length + 3) & ~3UL;
    }
    return at == used ? used : 0;
}

unsigned long wifi_nvram_with_mac(const unsigned char *nvram, unsigned long length, const unsigned char mac[6],
                                  unsigned char *out, unsigned long room)
{
    static const char hex[] = "0123456789abcdef", key[] = "macaddr=";
    unsigned long at = 0;
    int line_start = 1;
    if (length > room)
        return 0;
    for (unsigned long i = 0; i < length; ++i) {
        if (line_start) {
            unsigned long k = 0;
            while (key[k] && i + k < length && nvram[i + k] == (unsigned char)key[k])
                ++k;
            if (!key[k]) {
                for (unsigned long j = 0; j < length; ++j)
                    out[j] = nvram[j];
                return length;
            }
        }
        line_start = nvram[i] == '\n';
    }
    for (; at < length; ++at)
        out[at] = nvram[at];
    /* The text may end without a newline, and a NUL may end it. */
    while (at && !out[at - 1])
        --at;
    if (room - at < 1 + 8 + 17 + 1)
        return 0;
    if (at && out[at - 1] != '\n')
        out[at++] = '\n';
    for (unsigned k = 0; key[k]; ++k)
        out[at++] = (unsigned char)key[k];
    for (unsigned i = 0; i < 6; ++i) {
        out[at++] = (unsigned char)hex[mac[i] >> 4];
        out[at++] = (unsigned char)hex[mac[i] & 15];
        out[at++] = i < 5 ? ':' : '\n';
    }
    return at;
}

void wifi_mac_from_digest(const unsigned char digest[32], unsigned char mac[6])
{
    for (unsigned i = 0; i < 6; ++i)
        mac[i] = digest[i];
    mac[0] = (unsigned char)((mac[0] & 0xfc) | 0x02);
}
