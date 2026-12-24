/* SPDX-License-Identifier: GPL-2.0-only */
/* The search for the Bluetooth patchram, in made-up data and, when
 * BLUETOOL and BLUETOOL_HCD name them, in iOS's own BlueTool. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ios/lib/bluetool.h"

static unsigned char data[4 << 20], expected[1 << 20];

static size_t load(const char *path, unsigned char *to, size_t room)
{
    FILE *f = fopen(path, "rb");
    size_t n;
    assert(f);
    n = fread(to, 1, room, f);
    fclose(f);
    return n;
}

static size_t command(size_t at, unsigned char op, const char *text)
{
    data[at] = op;
    data[at + 1] = 0xfc;
    data[at + 2] = (unsigned char)strlen(text);
    memcpy(data + at + 3, text, strlen(text));
    return at + 3 + strlen(text);
}

int main(void)
{
    unsigned long size = 0;
    size_t start, end, n;
    memset(data, 0x4c, 64); /* near misses */
    n = command(64, 0x4c, "BCM4325D1 Other Module");
    n = command(n, 0x4e, "\1\2\3\4");
    start = n + 5;
    n = command(start, 0x4c, "\1\2 4c");
    n = command(n, 0x4c, "BCM4329B1 37.4 MHz Class 1.5 Olympic X17 USI Module");
    end = command(n, 0x4e, "\1\2\3\4");
    assert(bluetool_patchram(data, end + 20, &size) == data + start && size == end - start);
    for (size_t cut = 0; cut < end; ++cut)
        assert(!bluetool_patchram(data, cut, &size));
    data[n] = 0; /* not closed */
    assert(!bluetool_patchram(data, end + 20, &size));
    if (getenv("BLUETOOL") && getenv("BLUETOOL_HCD")) {
        const unsigned char *found;
        n = load(getenv("BLUETOOL"), data, sizeof(data));
        found = bluetool_patchram(data, n, &size);
        assert(found && size == load(getenv("BLUETOOL_HCD"), expected, sizeof(expected)) && !memcmp(found, expected, size));
        puts("bluetool: iOS's BlueTool matches");
    }
    puts("bluetool: ok");
    return 0;
}
