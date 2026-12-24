/* SPDX-License-Identifier: GPL-2.0-only */
/* The iPad 1's Bluetooth firmware inside iOS's /usr/sbin/BlueTool.
 *
 * BlueTool holds the patchram of every Broadcom chip Apple used: each a run
 * of Write_RAM HCI commands (4c fc, a length byte, that many bytes) closed
 * by a Launch_RAM (4e fc), with the name of its module in the data. The
 * run is what Linux takes as BCM4329B1.hcd.
 *
 * Pure computation; shared by the iOS helper and the host tests. */
#ifndef NERVES_BLUETOOL_H
#define NERVES_BLUETOOL_H

/* The iPad 1's patchram in tool, its length in *size; 0 if there is none. */
const unsigned char *bluetool_patchram(const unsigned char *tool, unsigned long length, unsigned long *size);
#endif
