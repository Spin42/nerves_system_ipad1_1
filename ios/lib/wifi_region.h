/* SPDX-License-Identifier: GPL-2.0-only */
/* The Wi-Fi firmware region of the Nerves disk (docs/DESIGN.md), which the
 * helper fills with Apple's BCM4329 firmware and NVRAM from iOS:
 *
 *   0   "NWF1"
 *   4   u32 LE: number of files (at most WIFI_REGION_FILES)
 *   8   u32 LE: length of the used part, from offset 0
 *   12  u32 LE: CRC-32 (the environment's) of bytes 16..used
 *   16  per file: 32-byte NUL-padded name, u32 LE length, data, padding to 4
 *
 * Pure computation; shared by the iOS helper and the host tests. */
#ifndef NERVES_WIFI_REGION_H
#define NERVES_WIFI_REGION_H

/* Position and size of the region on the Nerves disk. */
#define WIFI_REGION_OFFSET ((2048UL + 256) * 512)
#define WIFI_REGION_SIZE (768UL << 10)
#define WIFI_REGION_FILES 8
#define WIFI_REGION_NAME 32

struct wifi_file {
    const char *name;
    const unsigned char *data;
    unsigned long length;
};

/* Writes the region for these files into region (room bytes) and returns
 * the length of its used part, or 0 if they do not fit or a name is too
 * long. Bytes after the used part are left as they are. */
unsigned long wifi_region_build(unsigned char *region, unsigned long room, const struct wifi_file *files,
                                unsigned count);

/* The length of the used part of a valid region, or 0. */
unsigned long wifi_region_used(const unsigned char *region, unsigned long size);

/* The NVRAM text with a "macaddr=" line added when it has none, written to
 * out (room bytes); returns its length, or 0 if it does not fit. */
unsigned long wifi_nvram_with_mac(const unsigned char *nvram, unsigned long length, const unsigned char mac[6],
                                  unsigned char *out, unsigned long room);

/* A stable, locally administered unicast address from a digest of the
 * iPad's serial number, for when iOS does not give its own. */
void wifi_mac_from_digest(const unsigned char digest[32], unsigned char mac[6]);
#endif
