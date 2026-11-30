/* SPDX-License-Identifier: GPL-2.0-only */
/* The launcher's decisions on a disk image that fwup wrote:
 *   test_boot_flow DISK OUT
 * reads the firmware environment, selects the slot, checks that slot's boot
 * image and writes its payload to OUT, as the helper does for k48ap-hold.
 * Prints the slot and what was decided, and writes the environment back as
 * the helper would. It also keeps a Wi-Fi firmware region on the disk: it
 * writes one when there is none, and fails if one it wrote has changed. */
#include "../ios/lib/bootimage.h"
#include "../ios/lib/slot.h"
#include "../ios/lib/uboot_env.h"
#include "../ios/lib/wifi_region.h"
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char env[UBOOT_ENV_SIZE], region[WIFI_REGION_SIZE], expected[WIFI_REGION_SIZE];

int main(int argc, char **argv)
{
    static const char *const names[] = {"start", "trial", "reverted", "no-fallback", "none", "full"};
    static const unsigned char firmware[] = "firmware stand-in", nvram[] = "boardtype=0x509\nmacaddr=02:00:00:00:00:01\n";
    const struct wifi_file files[2] = {{"brcmfmac4329-sdio.bin", firmware, sizeof(firmware)},
                                       {"brcmfmac4329-sdio.txt", nvram, sizeof(nvram) - 1}};
    unsigned char header[BOOT_IMAGE_HEADER], digest[32], *payload;
    char name[] = "?.ipad1_boot_block", slot = 0;
    unsigned long long offset;
    unsigned long length, used;
    enum slot_result decision;
    FILE *disk, *f;
    if (argc != 3 || !(disk = fopen(argv[1], "r+b")))
        return 2;
    if (fseek(disk, UBOOT_ENV_OFFSET, SEEK_SET) || fread(env, 1, sizeof(env), disk) != sizeof(env) ||
        !uboot_env_valid(env, sizeof(env)))
        return 3;
    decision = slot_select(env, sizeof(env), &slot);
    if (decision == SLOT_NONE || decision == SLOT_ENV_FULL)
        return 4;
    name[0] = slot;
    offset = boot_image_offset(uboot_env_get(env, sizeof(env), name));
    if (!offset || offset % 4096 || fseek(disk, (long)offset, SEEK_SET) ||
        fread(header, 1, sizeof(header), disk) != sizeof(header) || !(length = boot_image_length(header)) ||
        length > BOOT_PAYLOAD_MAX || !(payload = malloc(length)) || fread(payload, 1, length, disk) != length)
        return 5;
    SHA256(payload, length, digest);
    if (!boot_image_digest_matches(header, digest))
        return 6;
    if (!(f = fopen(argv[2], "wb")) || fwrite(payload, 1, length, f) != length)
        return 7;
    fclose(f);
    if (fseek(disk, UBOOT_ENV_OFFSET, SEEK_SET) || fwrite(env, 1, sizeof(env), disk) != sizeof(env))
        return 8;

    memset(expected, 0, sizeof(expected));
    used = wifi_region_build(expected, sizeof(expected), files, 2);
    if (!used || fseek(disk, WIFI_REGION_OFFSET, SEEK_SET) || fread(region, 1, sizeof(region), disk) != sizeof(region))
        return 9;
    if (wifi_region_used(region, sizeof(region))) {
        if (memcmp(region, expected, used))
            return 10;
    } else if (fseek(disk, WIFI_REGION_OFFSET, SEEK_SET) || fwrite(expected, 1, used, disk) != used) {
        return 11;
    }
    fclose(disk);
    printf("%c %s\n", slot, names[decision]);
    free(payload);
    return 0;
}
