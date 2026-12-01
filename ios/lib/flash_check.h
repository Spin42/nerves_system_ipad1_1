/* SPDX-License-Identifier: GPL-2.0-only */
/* The flash this system supports, checked against what iOS reports before
 * anything touches the disk.
 *
 * iOS describes its flash in the IORegistry entry of class
 * IOFlashStorageDevice. flash_read() writes that entry's properties as text,
 * one "key=value" line each: numbers in decimal, booleans as true/false,
 * data as text when printable (up to its first NUL) and as hex otherwise;
 * an array gives "key.count=N" and its dictionaries' properties as
 * "key[i].name=value". flash_check() is pure computation, shared by the iOS
 * programs and the host tests. */
#ifndef NERVES_FLASH_CHECK_H
#define NERVES_FLASH_CHECK_H

#define FLASH_TEXT_MAX 8192

/* The properties of the IOFlashStorageDevice entry, as text into out.
 * Returns 0, or -1 when iOS has no such entry or it cannot be read. */
int flash_read(char *out, unsigned long size);

/* 0 when every line of profile appears, exactly, as a line of have. Else -1,
 * with why set to the first line of profile that is missing or different
 * and, when have has that key, the value it has. */
int flash_check(const char *have, const char *profile, char *why, unsigned long why_size);
#endif
