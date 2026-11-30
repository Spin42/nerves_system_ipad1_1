/* SPDX-License-Identifier: GPL-2.0-only */
/* Host test of the Wi-Fi firmware region and the NVRAM's MAC line. With
 * an output path, also writes a region holding a firmware and an NVRAM
 * stand-in, for readers in other languages to check. */
#include "../ios/lib/uboot_env.h"
#include "../ios/lib/wifi_region.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned char region[WIFI_REGION_SIZE], other[WIFI_REGION_SIZE], firmware[300001];

static const char *nvram(const unsigned char *data, unsigned long length)
{
    static char text[4096];
    assert(length < sizeof(text));
    memcpy(text, data, length);
    text[length] = 0;
    return text;
}

int main(int argc, char **argv)
{
    static const unsigned char mac[6] = {0x02, 0x4b, 0x34, 0x38, 0x00, 0x03};
    static const char plain[] = "sromrev=3\nboardtype=0x509\n";
    unsigned char out[256], digest[32], derived[6];
    unsigned long used, n;
    struct wifi_file files[2];

    for (unsigned long i = 0; i < sizeof(firmware); ++i)
        firmware[i] = (unsigned char)(i * 7 + 3);
    n = wifi_nvram_with_mac((const unsigned char *)plain, strlen(plain), mac, out, sizeof(out));
    assert(!strcmp(nvram(out, n), "sromrev=3\nboardtype=0x509\nmacaddr=02:4b:34:38:00:03\n"));
    /* No final newline, or a final NUL. */
    n = wifi_nvram_with_mac((const unsigned char *)"a=1", 3, mac, out, sizeof(out));
    assert(!strcmp(nvram(out, n), "a=1\nmacaddr=02:4b:34:38:00:03\n"));
    n = wifi_nvram_with_mac((const unsigned char *)"a=1\n\0", 5, mac, out, sizeof(out));
    assert(!strcmp(nvram(out, n), "a=1\nmacaddr=02:4b:34:38:00:03\n"));
    /* An address already there stays; "xmacaddr=" is not one. */
    n = wifi_nvram_with_mac((const unsigned char *)"a=1\nmacaddr=00:11:22:33:44:55\n", 30, mac, out, sizeof(out));
    assert(n == 30 && !memcmp(out, "a=1\nmacaddr=00:11:22:33:44:55\n", 30));
    n = wifi_nvram_with_mac((const unsigned char *)"xmacaddr=1\n", 11, mac, out, sizeof(out));
    assert(!strcmp(nvram(out, n), "xmacaddr=1\nmacaddr=02:4b:34:38:00:03\n"));
    assert(!wifi_nvram_with_mac((const unsigned char *)plain, strlen(plain), mac, out, strlen(plain) + 10));

    memset(digest, 0xff, sizeof(digest));
    wifi_mac_from_digest(digest, derived);
    assert(derived[0] == 0xfe && derived[5] == 0xff);
    digest[0] = 0x01;
    wifi_mac_from_digest(digest, derived);
    assert(derived[0] == 0x02);

    n = wifi_nvram_with_mac((const unsigned char *)plain, strlen(plain), mac, out, sizeof(out));
    files[0] = (struct wifi_file){"brcmfmac4329-sdio.bin", firmware, sizeof(firmware)};
    files[1] = (struct wifi_file){"brcmfmac4329-sdio.txt", out, n};
    memset(region, 0xff, sizeof(region));
    used = wifi_region_build(region, sizeof(region), files, 2);
    assert(used == 16 + 36 + 300004 + 36 + ((n + 3) & ~3UL));
    assert(!memcmp(region, "NWF1", 4) && region[4] == 2 && region[16 + 21] == 0);
    assert(wifi_region_used(region, sizeof(region)) == used);
    assert(!memcmp(region + 16 + 36, firmware, sizeof(firmware)) && region[16 + 36 + 300001] == 0);
    /* Building again gives the same bytes; any change is refused. */
    memset(other, 0, sizeof(other));
    assert(wifi_region_build(other, sizeof(other), files, 2) == used && !memcmp(region, other, used));
    for (unsigned long bit = 0; bit < 8 * 64; bit += 5) {
        region[bit / 8] ^= 1 << bit % 8;
        assert(!wifi_region_used(region, sizeof(region)));
        region[bit / 8] ^= 1 << bit % 8;
    }
    region[used - 1] ^= 1;
    assert(!wifi_region_used(region, sizeof(region)));
    region[used - 1] ^= 1;
    assert(!wifi_region_used(region, used - 1));
    memset(other, 0xff, sizeof(other));
    assert(!wifi_region_used(other, sizeof(other)));
    /* Limits. */
    assert(!wifi_region_build(other, 300000, files, 2));
    assert(!wifi_region_build(other, sizeof(other), files, 0));
    files[0].name = "a-name-of-exactly-thirty-two-cha";
    assert(!wifi_region_build(other, sizeof(other), files, 2));

    if (argc == 2) {
        FILE *f = fopen(argv[1], "wb");
        assert(f && fwrite(region, 1, sizeof(region), f) == sizeof(region));
        fclose(f);
    }
    puts("wifi_region: ok");
    return 0;
}
