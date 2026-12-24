/* SPDX-License-Identifier: GPL-2.0-only */
#include "bluetool.h"

#define CHIP "BCM4329B1 "
#define MODULE " X17 USI Module"

static int starts(const unsigned char *p, const unsigned char *end, const char *text)
{
    for (; *text; ++p, ++text)
        if (p == end || *p != (unsigned char)*text)
            return 0;
    return 1;
}

/* CHIP and, further on in the same printable text, MODULE */
static int is_ours(const unsigned char *p, const unsigned char *end)
{
    for (; p != end; ++p)
        if (starts(p, end, CHIP))
            for (const unsigned char *q = p; q != end && *q >= ' ' && *q <= '~'; ++q)
                if (starts(q, end, MODULE))
                    return 1;
    return 0;
}

const unsigned char *bluetool_patchram(const unsigned char *tool, unsigned long length, unsigned long *size)
{
    unsigned long i = 0;
    while (i + 3 <= length) {
        unsigned long j = i;
        while (j + 3 <= length && tool[j] == 0x4c && tool[j + 1] == 0xfc)
            j += 3 + tool[j + 2];
        if (j == i || j + 3 > length || tool[j] != 0x4e || tool[j + 1] != 0xfc || j + 3 + tool[j + 2] > length) {
            ++i;
            continue;
        }
        j += 3 + tool[j + 2];
        if (is_ours(tool + i, tool + j)) {
            *size = j - i;
            return tool + i;
        }
        i = j;
    }
    return 0;
}
