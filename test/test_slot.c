/* SPDX-License-Identifier: GPL-2.0-only */
/* Host test of slot selection. */
#include "../ios/lib/slot.h"
#include "../ios/lib/uboot_env.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned char env[UBOOT_ENV_SIZE];

static void make(const char *active, const char *a, const char *b, const char *booted)
{
    unsigned crc;
    memset(env, 0xff, sizeof(env));
    env[4] = 0;
    crc = uboot_env_crc32(env + 4, sizeof(env) - 4);
    env[0] = crc; env[1] = crc >> 8; env[2] = crc >> 16; env[3] = crc >> 24;
    if (active) assert(!uboot_env_set(env, sizeof(env), "nerves_fw_active", active));
    if (a) assert(!uboot_env_set(env, sizeof(env), "a.nerves_fw_validated", a));
    if (b) assert(!uboot_env_set(env, sizeof(env), "b.nerves_fw_validated", b));
    if (booted) assert(!uboot_env_set(env, sizeof(env), "nerves_fw_booted", booted));
}

static const char *get(const char *name) { return uboot_env_get(env, sizeof(env), name); }

int main(void)
{
    unsigned char before[sizeof(env)];
    char slot = 0;

    /* A validated slot starts and nothing is written. */
    make("a", "1", 0, "1");
    memcpy(before, env, sizeof(env));
    assert(slot_select(env, sizeof(env), &slot) == SLOT_START && slot == 'a');
    assert(!memcmp(before, env, sizeof(env)));

    /* Firmware from before validation existed counts as validated. */
    make("b", 0, 0, 0);
    assert(slot_select(env, sizeof(env), &slot) == SLOT_START && slot == 'b');

    /* An upgrade gets one trial, which is recorded. */
    make("b", "1", "0", "0");
    assert(slot_select(env, sizeof(env), &slot) == SLOT_START_TRIAL && slot == 'b');
    assert(!strcmp(get("nerves_fw_booted"), "1") && !strcmp(get("nerves_fw_active"), "b"));

    /* The next start without validation reverts, once. */
    assert(slot_select(env, sizeof(env), &slot) == SLOT_REVERTED && slot == 'a');
    assert(!strcmp(get("nerves_fw_active"), "a") && !strcmp(get("b.nerves_fw_validated"), "0"));
    assert(slot_select(env, sizeof(env), &slot) == SLOT_START && slot == 'a');

    /* A trial that validated itself stays. */
    make("b", "1", "1", "1");
    assert(slot_select(env, sizeof(env), &slot) == SLOT_START && slot == 'b');

    /* With no validated slot to return to, the failed one starts again. */
    make("a", "0", "0", "1");
    assert(slot_select(env, sizeof(env), &slot) == SLOT_NO_FALLBACK && slot == 'a');
    make("a", "0", 0, "1");
    assert(slot_select(env, sizeof(env), &slot) == SLOT_NO_FALLBACK && slot == 'a');

    make(0, "1", "1", "1");
    assert(slot_select(env, sizeof(env), &slot) == SLOT_NONE);
    make("c", "1", "1", "1");
    assert(slot_select(env, sizeof(env), &slot) == SLOT_NONE);
    puts("slot: ok");
    return 0;
}
