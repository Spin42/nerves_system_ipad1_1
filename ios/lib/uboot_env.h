/* SPDX-License-Identifier: GPL-2.0-only */
/* The firmware environment block of the Nerves disk: a little-endian CRC-32
 * of the rest of the block, then NUL-terminated "name=value" strings ended
 * by an empty string. Pure computation; shared by the iOS tool and the host
 * tests. */
#ifndef NERVES_UBOOT_ENV_H
#define NERVES_UBOOT_ENV_H

/* Position and size of the block on the Nerves disk, as in fwup.conf. */
#define UBOOT_ENV_OFFSET (2048UL * 512)
#define UBOOT_ENV_SIZE (256UL * 512)

unsigned uboot_env_crc32(const unsigned char *data, unsigned long length);

/* Nonzero if the checksum matches and the strings are well formed. */
int uboot_env_valid(const unsigned char *env, unsigned long size);

/* The value of a variable in a valid block, or a null pointer. */
const char *uboot_env_get(const unsigned char *env, unsigned long size, const char *name);

/* Set a variable in a valid block, replacing any earlier value, and renew
 * the checksum. Returns 0, or -1 if the block is invalid or too full; the
 * block is unchanged then. */
int uboot_env_set(unsigned char *env, unsigned long size, const char *name, const char *value);
#endif
