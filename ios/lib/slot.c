/* SPDX-License-Identifier: GPL-2.0-only */
#include "slot.h"
#include "uboot_env.h"

static int is(const char *value, char expected)
{
    return value && value[0] == expected && !value[1];
}

static const char *validated(const unsigned char *env, unsigned long size, char slot)
{
    char name[] = "?.nerves_fw_validated";
    name[0] = slot;
    return uboot_env_get(env, size, name);
}

enum slot_result slot_select(unsigned char *env, unsigned long size, char *slot)
{
    const char *active = uboot_env_get(env, size, "nerves_fw_active");
    char other, value[2] = {0, 0};
    if (!is(active, 'a') && !is(active, 'b'))
        return SLOT_NONE;
    *slot = active[0];
    if (!is(validated(env, size, *slot), '0'))
        return SLOT_START;
    if (!is(uboot_env_get(env, size, "nerves_fw_booted"), '1'))
        return uboot_env_set(env, size, "nerves_fw_booted", "1") ? SLOT_ENV_FULL : SLOT_START_TRIAL;
    other = *slot == 'a' ? 'b' : 'a';
    if (!is(validated(env, size, other), '1'))
        return SLOT_NO_FALLBACK;
    value[0] = other;
    if (uboot_env_set(env, size, "nerves_fw_active", value))
        return SLOT_ENV_FULL;
    *slot = other;
    return SLOT_REVERTED;
}
