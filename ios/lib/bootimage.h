/* SPDX-License-Identifier: GPL-2.0-only */
/* A firmware slot's boot image as boot/make-boot-image.py writes it: a
 * 512-byte header ("NIPB", version 1, payload length, payload SHA-256) and
 * the payload. Pure computation; shared by the iOS helper and host tests. */
#ifndef NERVES_BOOTIMAGE_H
#define NERVES_BOOTIMAGE_H

#define BOOT_IMAGE_HEADER 512UL
/* The room each slot has for its image on the Nerves disk. */
#define BOOT_IMAGE_MAX (32UL << 20)
/* The largest payload k48ap-hold stages below iBEC. */
#define BOOT_PAYLOAD_MAX (8UL << 20)

/* The byte offset on the Nerves disk named by a decimal count of 512-byte
 * blocks, or 0 if the text is not such a number. */
unsigned long long boot_image_offset(const char *blocks);

/* The payload length a header announces, or 0 if it is not a valid header. */
unsigned long boot_image_length(const unsigned char header[BOOT_IMAGE_HEADER]);

/* Nonzero if digest is the SHA-256 the header records for its payload. */
int boot_image_digest_matches(const unsigned char header[BOOT_IMAGE_HEADER], const unsigned char digest[32]);
#endif
