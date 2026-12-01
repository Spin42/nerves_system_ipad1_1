/* SPDX-License-Identifier: GPL-2.0-only */
/* flash_check() against the supported profile: what iOS 5.1.1 reports on the
 * tested iPad1,1 passes; any other flash is refused, with the reason. */
#include <stdio.h>
#include <string.h>
#include "../ios/lib/flash_check.h"
#include "../ios/lib/flash_profile.h"

static int failures;

static void expect(const char *name, const char *have, int result, const char *why_part)
{
    char why[256];
    int r = flash_check(have, FLASH_PROFILE, why, sizeof(why));
    if (r != result || (why_part && !strstr(why, why_part))) {
        printf("FAIL %s: result %d, why \"%s\"\n", name, r, why);
        failures++;
    }
}

/* the profile with one line replaced (or removed when to is NULL) */
static void variant(char *out, size_t size, const char *from, const char *to)
{
    const char *at = strstr(FLASH_PROFILE, from);
    size_t head = (size_t)(at - FLASH_PROFILE), from_n = strlen(from);
    snprintf(out, size, "%.*s%s%s", (int)head, FLASH_PROFILE, to ? to : "", at + from_n);
}

int main(void)
{
    char have[FLASH_TEXT_MAX];
    /* iOS reports more than the profile, in its own order */
    snprintf(have, sizeof(have), "name=disk\ncompatible=nand\nchannels.count=2\n%sdevice_type=nand\n", FLASH_PROFILE);
    expect("the tested iPad", have, 0, NULL);

    variant(have, sizeof(have), "#ce-blocks=4096\n", "#ce-blocks=8192\n");
    expect("twice the blocks", have, -1, "#ce-blocks: iOS reports 8192, supported is 4096");
    variant(have, sizeof(have), "device-readid=1174693932\n", "device-readid=3634960556\n");
    expect("another chip", have, -1, "device-readid: iOS reports");
    variant(have, sizeof(have), "ce-bitmap=1285\n", "ce-bitmap=257\n");
    expect("two chip enables", have, -1, "ce-bitmap");
    variant(have, sizeof(have), "#ce=4\n", "#ce=40\n");
    expect("a value that only starts the same", have, -1, "#ce: iOS reports 40");
    variant(have, sizeof(have), "#spare-bytes=224\n", NULL);
    expect("a missing property", have, -1, "#spare-bytes: not reported by iOS");
    variant(have, sizeof(have), "ppn-device=false\n", "ppn-device=true\n");
    expect("a PPN device", have, -1, "ppn-device: iOS reports true");
    expect("nothing reported", "", -1, "not reported by iOS");

    if (failures)
        return 1;
    printf("flash_check: the tested flash passes; other geometry, chips, layouts and missing properties are refused\n");
    return 0;
}
