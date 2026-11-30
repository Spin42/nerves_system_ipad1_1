/* SPDX-License-Identifier: GPL-2.0-only */
/* Which firmware slot to start, from the firmware environment. Pure
 * computation; shared by the iOS helper and the host tests.
 *
 * An upgrade leaves its slot active and unvalidated with nerves_fw_booted=0.
 * That slot gets one trial start. If it has not validated itself by the
 * following start, the other slot is made active again, provided that one
 * is validated. */
#ifndef NERVES_SLOT_H
#define NERVES_SLOT_H

enum slot_result {
    SLOT_START,        /* start the slot; the environment is unchanged */
    SLOT_START_TRIAL,  /* start the slot; its trial is now recorded */
    SLOT_REVERTED,     /* start the slot; it replaced a failed trial */
    SLOT_NO_FALLBACK,  /* start the slot again: its trial failed and the
                          other slot is not validated */
    SLOT_NONE,         /* the environment names no slot */
    SLOT_ENV_FULL,     /* the environment could not be updated */
};

/* Decides and updates env in place. *slot is 'a' or 'b' unless SLOT_NONE. */
enum slot_result slot_select(unsigned char *env, unsigned long size, char *slot);
#endif
