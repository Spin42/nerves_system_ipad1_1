/* SPDX-License-Identifier: GPL-2.0-only */
#include "uboot_env.h"

unsigned uboot_env_crc32(const unsigned char *data, unsigned long length)
{
    unsigned crc = 0xffffffffU;
    while (length--) {
        crc ^= *data++;
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320U & -(crc & 1));
    }
    return ~crc;
}

static unsigned long text_length(const char *s)
{
    unsigned long n = 0;
    while (s[n])
        ++n;
    return n;
}

/* Offset of the empty string that ends the list, or 0 if it is malformed. */
static unsigned long list_end(const unsigned char *env, unsigned long size)
{
    unsigned long at = 4;
    while (at < size && env[at]) {
        int equals = 0;
        if (env[at] == '=')
            return 0;
        while (at < size && env[at]) {
            if (env[at] == '=')
                equals = 1;
            ++at;
        }
        if (at == size || !equals)
            return 0;
        ++at;
    }
    return at < size ? at : 0;
}

int uboot_env_valid(const unsigned char *env, unsigned long size)
{
    unsigned stored;
    if (size < 8)
        return 0;
    stored = env[0] | env[1] << 8 | env[2] << 16 | (unsigned)env[3] << 24;
    return stored == uboot_env_crc32(env + 4, size - 4) && list_end(env, size);
}

const char *uboot_env_get(const unsigned char *env, unsigned long size, const char *name)
{
    unsigned long at = 4, length = text_length(name);
    while (at < size && env[at]) {
        const char *entry = (const char *)env + at;
        unsigned long i = 0;
        while (i < length && entry[i] == name[i])
            ++i;
        if (i == length && entry[i] == '=')
            return entry + length + 1;
        at += text_length(entry) + 1;
    }
    return 0;
}

int uboot_env_set(unsigned char *env, unsigned long size, const char *name, const char *value)
{
    unsigned long end, at, n = text_length(name), v = text_length(value), i, old = 0, old_length = 0;
    const char *current;
    unsigned crc;
    if (!n || !uboot_env_valid(env, size))
        return -1;
    for (i = 0; i < n; ++i)
        if (name[i] == '=')
            return -1;
    end = list_end(env, size);
    current = uboot_env_get(env, size, name);
    if (current) {
        old = (unsigned long)(current - (const char *)env) - n - 1;
        old_length = n + 1 + text_length(current) + 1;
    }
    if (size - (end - old_length) < n + v + 3)
        return -1;
    if (current) {
        for (i = old + old_length; i < end; ++i)
            env[i - old_length] = env[i];
        end -= old_length;
    }
    at = end;
    for (i = 0; i < n; ++i)
        env[at++] = (unsigned char)name[i];
    env[at++] = '=';
    for (i = 0; i < v; ++i)
        env[at++] = (unsigned char)value[i];
    env[at++] = 0;
    env[at++] = 0;
    /* Bytes left over from a longer earlier list are not part of the list. */
    for (; at < end + old_length && at < size; ++at)
        env[at] = 0xff;
    crc = uboot_env_crc32(env + 4, size - 4);
    env[0] = crc & 0xff;
    env[1] = crc >> 8 & 0xff;
    env[2] = crc >> 16 & 0xff;
    env[3] = crc >> 24;
    return 0;
}
