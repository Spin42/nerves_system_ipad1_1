/* SPDX-License-Identifier: GPL-2.0-only */
/* The flash this system supports, as iOS 5.1.1 reports it in its
 * IOFlashStorageDevice entry on the tested iPad1,1 (ios/lib/flash_check.h):
 * raw Micron NAND (read ID 2c 68 04 46), 4 chip enables (ce-bitmap 0x505) on
 * 2 buses, 4096 blocks of 256 pages of 4096 + 224 bytes, 12 metadata bytes
 * per page (10 valid), 30-bit ECC, vendor type 0x120014. The flash tools and
 * the layout on the flash are built for exactly this; on anything else the
 * launcher stops before it touches a disk. */
#ifndef NERVES_FLASH_PROFILE_H
#define NERVES_FLASH_PROFILE_H

#define FLASH_PROFILE                     \
    "ppn-device=false\n"                  \
    "toggle-device=false\n"               \
    "device-readid=1174693932\n"          \
    "vendor-type=1179668\n"               \
    "#databus=2\n"                        \
    "#ce=4\n"                             \
    "ce-bitmap=1285\n"                    \
    "#ce-blocks=4096\n"                   \
    "#block-pages=256\n"                  \
    "#page-bytes=4096\n"                  \
    "#spare-bytes=224\n"                  \
    "logical-page-size=4096\n"            \
    "meta-per-logical-page=12\n"          \
    "valid-meta-per-logical-page=10\n"    \
    "banks-per-ce=2\n"                    \
    "ecc-correctable=30\n"                \
    "bbt-format=7\n"
#endif
