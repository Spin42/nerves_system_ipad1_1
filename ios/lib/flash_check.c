/* SPDX-License-Identifier: GPL-2.0-only */
#include "flash_check.h"

/* Length of the line at s (up to '\n' or the end). */
static unsigned long line_len(const char *s)
{
    unsigned long n = 0;
    while (s[n] && s[n] != '\n')
        n++;
    return n;
}

static int same(const char *a, const char *b, unsigned long n)
{
    for (unsigned long i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

/* The line of text that equals line[0..n), or that starts with its first
 * key_n bytes when key_n is not zero; a null pointer when there is none. */
static const char *find_line(const char *text, const char *line, unsigned long n, unsigned long key_n)
{
    while (*text) {
        unsigned long m = line_len(text);
        if (key_n ? m > key_n && same(text, line, key_n) : m == n && same(text, line, n))
            return text;
        text += m;
        if (*text == '\n')
            text++;
    }
    return 0;
}

/* Appends s[0..n) to out, keeping a terminating NUL within size. */
static void put(char *out, unsigned long size, unsigned long *at, const char *s, unsigned long n)
{
    for (unsigned long i = 0; i < n && *at + 1 < size; i++)
        out[(*at)++] = s[i];
    if (size)
        out[*at < size ? *at : size - 1] = 0;
}

static void puts_z(char *out, unsigned long size, unsigned long *at, const char *s)
{
    unsigned long n = 0;
    while (s[n])
        n++;
    put(out, size, at, s, n);
}

int flash_check(const char *have, const char *profile, char *why, unsigned long why_size)
{
    unsigned long at = 0;
    if (why_size)
        why[0] = 0;
    while (*profile) {
        unsigned long n = line_len(profile), key_n = 0;
        while (key_n < n && profile[key_n] != '=')
            key_n++;
        if (n && !find_line(have, profile, n, 0)) {
            const char *got = key_n < n ? find_line(have, profile, n, key_n + 1) : 0;
            put(why, why_size, &at, profile, key_n);
            if (got) {
                puts_z(why, why_size, &at, ": iOS reports ");
                put(why, why_size, &at, got + key_n + 1, line_len(got) - key_n - 1);
            } else
                puts_z(why, why_size, &at, ": not reported by iOS");
            puts_z(why, why_size, &at, ", supported is ");
            put(why, why_size, &at, profile + key_n + 1, n > key_n ? n - key_n - 1 : 0);
            return -1;
        }
        profile += n;
        if (*profile == '\n')
            profile++;
    }
    return 0;
}
