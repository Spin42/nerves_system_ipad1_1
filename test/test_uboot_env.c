/* SPDX-License-Identifier: GPL-2.0-only */
/* Host test of the firmware-environment editor. With a file argument, also
 * checks an environment block that fwup wrote. */
#include "../ios/lib/uboot_env.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned char env[UBOOT_ENV_SIZE];

static void make(const char *entries, unsigned long length)
{
    unsigned crc;
    memset(env, 0xff, sizeof(env));
    memcpy(env + 4, entries, length);
    crc = uboot_env_crc32(env + 4, sizeof(env) - 4);
    env[0] = crc; env[1] = crc >> 8; env[2] = crc >> 16; env[3] = crc >> 24;
}

int main(int argc, char **argv)
{
    assert(uboot_env_crc32((const unsigned char *)"123456789", 9) == 0xcbf43926U);

    make("a=1\0nerves_fw_active=b\0", 24);
    assert(uboot_env_valid(env, sizeof(env)));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "nerves_fw_active"), "b"));
    assert(!uboot_env_get(env, sizeof(env), "nerves_fw"));
    assert(!uboot_env_get(env, sizeof(env), "nerves_serial_number"));
    assert(!uboot_env_set(env, sizeof(env), "nerves_serial_number", "ABC123456789"));
    assert(uboot_env_valid(env, sizeof(env)));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "nerves_serial_number"), "ABC123456789"));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "a"), "1"));
    assert(!uboot_env_set(env, sizeof(env), "nerves_serial_number", "X"));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "nerves_serial_number"), "X"));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "nerves_fw_active"), "b"));
    assert(!uboot_env_set(env, sizeof(env), "a", "a-longer-value"));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "a"), "a-longer-value"));
    assert(!strcmp(uboot_env_get(env, sizeof(env), "nerves_serial_number"), "X"));
    assert(uboot_env_valid(env, sizeof(env)));
    assert(uboot_env_set(env, sizeof(env), "bad=name", "X") == -1);

    make("\0", 1);
    assert(uboot_env_valid(env, sizeof(env)));
    assert(!uboot_env_set(env, sizeof(env), "k", "v") && !strcmp(uboot_env_get(env, sizeof(env), "k"), "v"));

    make("a=1\0", 5);
    env[5] ^= 1;
    assert(!uboot_env_valid(env, sizeof(env)) && uboot_env_set(env, sizeof(env), "k", "v") == -1);
    make("novalue\0", 9);
    assert(!uboot_env_valid(env, sizeof(env)));
    memset(env, 0xff, sizeof(env));
    assert(!uboot_env_valid(env, sizeof(env)));

    /* A block with no room left is refused. */
    static char full[UBOOT_ENV_SIZE - 4];
    memset(full, 'x', sizeof(full));
    full[0] = 'k'; full[1] = '=';
    full[sizeof(full) - 2] = 0; full[sizeof(full) - 1] = 0;
    make(full, sizeof(full));
    assert(uboot_env_valid(env, sizeof(env)) && uboot_env_set(env, sizeof(env), "n", "v") == -1);

    if (argc == 2) {
        FILE *f = fopen(argv[1], "rb");
        assert(f && fread(env, 1, sizeof(env), f) == sizeof(env));
        fclose(f);
        assert(uboot_env_valid(env, sizeof(env)));
        assert(!uboot_env_set(env, sizeof(env), "nerves_serial_number", "ABC123456789"));
        f = fopen(argv[1], "wb");
        assert(f && fwrite(env, 1, sizeof(env), f) == sizeof(env));
        fclose(f);
    }
    puts("uboot_env: ok");
    return 0;
}
