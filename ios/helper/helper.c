/* SPDX-License-Identifier: GPL-2.0-only */
/* Root helper of the Nerves launcher for iPad1,1 on iOS 5.1.1 (9B206): the
 * boot loader's decisions, taken on iOS.
 *
 *   check  report what "boot" would do; writes nothing
 *   boot   choose the firmware slot, update the firmware environment and
 *          the Wi-Fi firmware region, stage the slot's payload and hand
 *          over to k48ap-hold (detached; its output goes to the log)
 *   flash  print the flash as iOS reports it, and whether it is supported
 *   request print the one-shot request Linux left for the bootloader in the
 *          firmware environment (ipad_boot_next, e.g. "bootloader") and
 *          clear it; prints nothing when there is none
 *
 * Before it opens any disk, the helper checks that the flash is the one this
 * system supports (ios/lib/flash_profile.h): on any other it stops, having
 * written nothing.
 *
 * The Nerves partition is found by name in the GPT that LwVM presents on
 * /dev/rdisk0s1. It carries a firmware environment, a Wi-Fi firmware region
 * and, per slot, a boot image (docs/DESIGN.md). This program applies the
 * trial-and-revert rule (ios/lib/slot.h), checks the active slot's boot
 * image and writes its payload to PAYLOAD for k48ap-hold. It also gives the
 * firmware the iPad's serial number and Apple's Wi-Fi, Bluetooth and
 * touchscreen firmware, which Linux cannot read here.
 *
 * Raw device I/O is in whole 4096-byte blocks at 4096-byte offsets. Lines go
 * out with write(): a stdio buffer would be lost at the exec. Nothing here
 * divides: the A4 has no divide instruction and no helper is linked.
 *
 * Exit status of check: 0 ready, 75 no Nerves partition, 77 unsupported
 * flash, 80 no firmware installed, anything else an error. Installed setuid root; accepts
 * nothing else. */
#include "bluetool.h"
#include "bootimage.h"
#include "flash_check.h"
#include "flash_profile.h"
#include "gpt_plan.h"
#include "slot.h"
#include "uboot_env.h"
#include "wifi_region.h"

typedef __SIZE_TYPE__ size_t;
typedef unsigned int uint32_t;
extern void *malloc(size_t);
extern void free(void *);
extern int memcmp(const void *, const void *, size_t);
extern void *memcpy(void *, const void *, size_t);
extern int strcmp(const char *, const char *);
extern unsigned char *CC_SHA256(const void *, uint32_t, unsigned char *);
extern int sysctlbyname(const char *, void *, size_t *, void *, size_t);
extern int setgid(unsigned int), setuid(unsigned int), getuid(void);
extern int open(const char *, int, ...), close(int), dup2(int, int), fsync(int);
extern long read(int, void *, size_t), write(int, const void *, size_t);
extern long pread(int, void *, size_t, long long), pwrite(int, const void *, size_t, long long);
extern long long lseek(int, long long, int);
extern int unlink(const char *);
extern int fork(void), setsid(void), waitpid(int, int *, int);
extern unsigned sleep(unsigned);
extern void (*signal(int, void (*)(int)))(int);
extern void sync(void);
extern int execve(const char *, char *const[], char *const[]);
extern void _exit(int);
extern int getifaddrs(void **), freeifaddrs(void *);
extern void *CFStringCreateWithCString(void *, const char *, unsigned);
extern unsigned long CFGetTypeID(void *), CFStringGetTypeID(void);
extern unsigned char CFStringGetCString(void *, char *, long, unsigned);
extern void CFRelease(void *);
extern unsigned long CFDataGetTypeID(void), CFDictionaryGetTypeID(void);
extern long CFDataGetLength(void *);
extern const unsigned char *CFDataGetBytePtr(void *);
extern void *CFDataCreate(void *, const unsigned char *, long);
extern void *CFPropertyListCreateWithData(void *, void *, unsigned long, long *, void **);
extern void *CFDictionaryGetValue(void *, void *);
extern void *IOServiceMatching(const char *);
extern unsigned IOServiceGetMatchingService(unsigned, void *);
extern void *IORegistryEntryCreateCFProperty(unsigned, void *, void *, unsigned);
extern int IOObjectRelease(unsigned);

#define FILES "/usr/local/nerves-ipad1/"
#define DISK "/dev/rdisk0s1"
#define PAYLOAD "/var/run/nerves-ipad1-payload.bin"
#define LOG "/var/log/nerves-ipad1.log"
#define WIFI "/usr/share/firmware/wifi/4329b1/"
#define BLUETOOL "/usr/sbin/BlueTool"
#define TOUCH "/usr/share/firmware/multitouch/iPad.mtprops"
#define TOUCH_CALIBRATION 1024
#define DECODER "/usr/local/nerves-ipad1/vxd375_fw.bin"
#define BLOCK 4096UL
#define UTF8 0x08000100U
#define O_RDWR 2
#define O_WRONLY_CREAT_TRUNC (0x0001 | 0x0200 | 0x0400)
#define AF_LINK 18
#define TRIES 5
#define RETRY_SECONDS 20

struct asset { const char *path; size_t length; unsigned char digest[32]; };
#include "assets.h"

static unsigned char gpt[2][GPT_SECTOR], env[UBOOT_ENV_SIZE], env_before[UBOOT_ENV_SIZE];
static unsigned char wifi_now[WIFI_REGION_SIZE], wifi_next[WIFI_REGION_SIZE], nvram[8192];
static char serial[32], flash_text[FLASH_TEXT_MAX];


static unsigned long length_of(const char *s)
{
    unsigned long n = 0;
    while (s[n])
        ++n;
    return n;
}

/* One line: a, the character c unless it is 0, then b. */
static void say3(const char *a, char c, const char *b)
{
    write(1, a, length_of(a));
    if (c)
        write(1, &c, 1);
    write(1, b, length_of(b));
    write(1, "\n", 1);
}

static void say(const char *s) { say3(s, 0, ""); }

static unsigned long round_up(unsigned long n) { return (n + BLOCK - 1) & ~(BLOCK - 1); }

static unsigned char *read_file(const char *path, size_t *size)
{
    int fd = open(path, 0);
    long long length;
    unsigned char *data;
    size_t n = 0;
    long r;
    if (fd < 0)
        return 0;
    length = lseek(fd, 0, 2);
    if (length < 0 || length > (16LL << 20) || lseek(fd, 0, 0) || !(data = malloc((size_t)length + 1))) {
        close(fd);
        return 0;
    }
    while (n < (size_t)length && (r = read(fd, data + n, (size_t)length - n)) > 0)
        n += (size_t)r;
    close(fd);
    if (n != (size_t)length) {
        free(data);
        return 0;
    }
    *size = n;
    return data;
}

/* The device, and the files of this package that k48ap-hold uses. */
static int verify(void)
{
    char model[32] = {0}, build[32] = {0};
    size_t ml = sizeof(model) - 1, bl = sizeof(build) - 1;
    if (sysctlbyname("hw.machine", model, &ml, 0, 0) || sysctlbyname("kern.osversion", build, &bl, 0, 0))
        return 1;
    if (strcmp(model, "iPad1,1") || strcmp(build, "9B206"))
        return 2;
    for (size_t i = 0; i < sizeof(assets) / sizeof(assets[0]); i++) {
        unsigned char digest[32];
        size_t n = 0;
        unsigned char *data = read_file(assets[i].path, &n);
        if (!data)
            return 3;
        CC_SHA256(data, (uint32_t)n, digest);
        free(data);
        if (n != assets[i].length || memcmp(digest, assets[i].digest, 32))
            return 4;
    }
    return 0;
}

/* The Nerves partition, opened for reading and writing, or -1. It is found
 * by name in the partition table, wherever it is on this iPad's disk. */
static int open_nerves(void)
{
    char node[] = DISK "s00";
    unsigned number;
    int fd = open(DISK, 0), ok;
    if (fd < 0)
        return -1;
    ok = pread(fd, gpt[0], GPT_SECTOR, (long long)(GPT_PRIMARY_HEADER * GPT_SECTOR)) == GPT_SECTOR &&
         pread(fd, gpt[1], GPT_SECTOR, (long long)(GPT_PRIMARY_ENTRIES * GPT_SECTOR)) == GPT_SECTOR;
    close(fd);
    number = ok ? gpt_find(gpt[0], gpt[1], "Nerves") : 0;
    if (!number)
        return -1;
    if (number < 10) {
        node[sizeof(node) - 3] = (char)('0' + number);
        node[sizeof(node) - 2] = 0;
    } else {
        node[sizeof(node) - 3] = '1';
        node[sizeof(node) - 2] = (char)('0' + number - 10);
    }
    return open(node, O_RDWR);
}

static int serial_number(void)
{
    unsigned service = IOServiceGetMatchingService(0, IOServiceMatching("IOPlatformExpertDevice"));
    void *key = CFStringCreateWithCString(0, "IOPlatformSerialNumber", UTF8);
    void *value = service && key ? IORegistryEntryCreateCFProperty(service, key, 0, 0) : 0;
    int ok = value && CFGetTypeID(value) == CFStringGetTypeID() &&
             CFStringGetCString(value, serial, sizeof(serial), UTF8);
    long n = 0;
    if (value)
        CFRelease(value);
    if (key)
        CFRelease(key);
    if (service)
        IOObjectRelease(service);
    for (; ok && serial[n]; ++n)
        if (!((serial[n] >= '0' && serial[n] <= '9') || (serial[n] >= 'A' && serial[n] <= 'Z')))
            ok = 0;
    if (!ok || n < 8)
        serial[0] = 0;
    return serial[0] != 0;
}

/* The Wi-Fi address of en0, iOS's Wi-Fi interface; 0 if there is none. */
static int wifi_address(unsigned char mac[6])
{
    struct ifaddrs_view { void *next; const char *name; unsigned flags; const unsigned char *addr; } *list, *i;
    int found = 0;
    if (getifaddrs((void **)&list))
        return 0;
    for (i = list; i && !found; i = i->next) {
        const unsigned char *a = i->addr;
        unsigned any = 0;
        /* struct sockaddr_dl: length, family, index, type, name length,
         * address length, selector length, then the name and the address. */
        if (strcmp(i->name, "en0") || !a || a[1] != AF_LINK || a[6] != 6)
            continue;
        for (int k = 0; k < 6; ++k) {
            mac[k] = a[8 + a[5] + k];
            any |= mac[k];
        }
        found = any && !(mac[0] & 1);
    }
    freeifaddrs(list);
    return found;
}

/* The value of a dictionary, checked to be of a type; not retained */
static void *value_of(void *dictionary, const char *name, unsigned long type)
{
    void *key = CFStringCreateWithCString(0, name, UTF8), *value = 0;
    if (key && dictionary)
        value = CFDictionaryGetValue(dictionary, key);
    if (key)
        CFRelease(key);
    return value && CFGetTypeID(value) == type ? value : 0;
}

/* The touch controller's firmware as CFData, or 0 */
static void *touch_firmware(void)
{
    size_t size = 0;
    unsigned char *file = read_file(TOUCH, &size);
    void *raw = file ? CFDataCreate(0, file, (long)size) : 0;
    void *properties = raw ? CFPropertyListCreateWithData(0, raw, 0, 0, 0) : 0, *found = 0;
    if (properties && CFGetTypeID(properties) == CFDictionaryGetTypeID())
        found = value_of(value_of(properties, "Z2F13,1", CFDictionaryGetTypeID()), "Constructed Firmware",
                         CFDataGetTypeID());
    if (found && CFDataGetLength(found) > 2 && CFDataGetBytePtr(found)[0] == 0x18 && CFDataGetBytePtr(found)[1] == 0xe1)
        found = CFDataCreate(0, CFDataGetBytePtr(found), CFDataGetLength(found));
    else
        found = 0;
    if (properties)
        CFRelease(properties);
    if (raw)
        CFRelease(raw);
    free(file);
    return found;
}

/* This iPad's touch calibration, which iOS's driver publishes, as CFData, or 0 */
static void *touch_calibration(void)
{
    unsigned service = IOServiceGetMatchingService(0, IOServiceMatching("AppleMultitouchZ2SPI"));
    void *key = CFStringCreateWithCString(0, "Calibration Data", UTF8);
    void *value = service && key ? IORegistryEntryCreateCFProperty(service, key, 0, 0) : 0;
    if (value && (CFGetTypeID(value) != CFDataGetTypeID() || CFDataGetLength(value) != TOUCH_CALIBRATION)) {
        CFRelease(value);
        value = 0;
    }
    if (key)
        CFRelease(key);
    if (service)
        IOObjectRelease(service);
    return value;
}

/* Builds the firmware region from iOS's files into wifi_next; wifi_now
 * holds the region as it is on the disk. Returns the number of bytes to
 * write (whole blocks), 0 when the disk already holds the same, or -1 when
 * iOS's files are missing. */
static long wifi_region(void)
{
    unsigned char *firmware, *text, *tool, *decoder, mac[6], digest[32];
    size_t firmware_size = 0, text_size = 0, tool_size = 0, decoder_size = 0;
    unsigned long nvram_size, used;
    struct wifi_file files[6];
    unsigned count = 2;
    void *touch, *calibration;
    firmware = read_file(WIFI "duo.bin", &firmware_size);
    text = read_file(WIFI "duo.txt", &text_size);
    if (!firmware || !text) {
        free(firmware);
        free(text);
        return -1;
    }
    if (!wifi_address(mac)) {
        CC_SHA256(serial, (uint32_t)length_of(serial), digest);
        wifi_mac_from_digest(digest, mac);
    }
    nvram_size = wifi_nvram_with_mac(text, text_size, mac, nvram, sizeof(nvram));
    files[0] = (struct wifi_file){"brcmfmac4329-sdio.bin", firmware, firmware_size};
    files[1] = (struct wifi_file){"brcmfmac4329-sdio.txt", nvram, nvram_size};
    memcpy(wifi_next, wifi_now, sizeof(wifi_next));
    tool = read_file(BLUETOOL, &tool_size);
    files[count].name = "BCM4329B1.hcd";
    if (tool && (files[count].data = bluetool_patchram(tool, tool_size, &files[count].length)))
        ++count;
    else
        say("Bluetooth: iOS's firmware is missing.");
    touch = touch_firmware();
    calibration = touch_calibration();
    if (touch && calibration) {
        files[count++] = (struct wifi_file){"z2f13.bin", CFDataGetBytePtr(touch), (unsigned long)CFDataGetLength(touch)};
        files[count++] = (struct wifi_file){"z2f13-calibration.bin", CFDataGetBytePtr(calibration), TOUCH_CALIBRATION};
    } else {
        say("Touchscreen: iOS's firmware or calibration is missing.");
    }
    decoder = read_file(DECODER, &decoder_size);
    if (decoder)
        files[count++] = (struct wifi_file){"vxd375_fw.bin", decoder, decoder_size};
    else
        say("Video decoder: its firmware is missing from the package.");
    used = nvram_size ? wifi_region_build(wifi_next, sizeof(wifi_next), files, count) : 0;
    if (touch)
        CFRelease(touch);
    if (calibration)
        CFRelease(calibration);
    free(decoder);
    free(tool);
    free(firmware);
    free(text);
    if (!used)
        return -1;
    return memcmp(wifi_next, wifi_now, round_up(used)) ? (long)round_up(used) : 0;
}

/* The slot's boot image, checked against its header; the payload starts
 * BOOT_IMAGE_HEADER bytes in. */
static unsigned char *boot_image(int disk, char slot, size_t *size)
{
    char name[] = "?.ipad1_boot_block";
    unsigned long long offset;
    unsigned char *image, digest[32];
    size_t length, total;
    name[0] = slot;
    offset = boot_image_offset(uboot_env_get(env, sizeof(env), name));
    if (!offset || (offset & (BLOCK - 1)) || !(image = malloc(BLOCK)))
        return 0;
    length = pread(disk, image, BLOCK, (long long)offset) == (long)BLOCK ? boot_image_length(image) : 0;
    free(image);
    if (!length || length > BOOT_PAYLOAD_MAX)
        return 0;
    total = round_up(BOOT_IMAGE_HEADER + length);
    if (!(image = malloc(total)))
        return 0;
    if (pread(disk, image, total, (long long)offset) != (long)total) {
        free(image);
        return 0;
    }
    CC_SHA256(image + BOOT_IMAGE_HEADER, (uint32_t)length, digest);
    if (!boot_image_digest_matches(image, digest)) {
        free(image);
        return 0;
    }
    *size = length;
    return image;
}

/* Writes data at offset and reads it back. */
static int write_checked(int disk, const unsigned char *data, unsigned long size, unsigned long long offset)
{
    unsigned char *check = malloc(size);
    int ok = check && pwrite(disk, data, size, (long long)offset) == (long)size && !fsync(disk) &&
             pread(disk, check, size, (long long)offset) == (long)size && !memcmp(check, data, size);
    free(check);
    return ok;
}

static int write_payload(const unsigned char *data, size_t size)
{
    int fd = open(PAYLOAD, O_WRONLY_CREAT_TRUNC, 0600), ok;
    if (fd < 0)
        return 0;
    ok = write(fd, data, size) == (long)size && !fsync(fd);
    close(fd);
    if (!ok)
        unlink(PAYLOAD);
    return ok;
}

/* 1 when iOS reports the supported flash; else 0, with the reason said */
static int flash_supported(void)
{
    char why[256];
    if (flash_read(flash_text, sizeof(flash_text))) {
        say("iOS does not describe its flash (no IOFlashStorageDevice); nothing was done.");
        return 0;
    }
    if (flash_check(flash_text, FLASH_PROFILE, why, sizeof(why))) {
        say("This iPad's flash is not the one this system supports; nothing was done.");
        say(why);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    char slot = 0;
    unsigned char *image;
    size_t image_size = 0;
    enum slot_result decision;
    long wifi;
    int booting, disk, error, child, log, input;

    if (argc != 2 || (strcmp(argv[1], "check") && strcmp(argv[1], "boot") && strcmp(argv[1], "flash") &&
                      strcmp(argv[1], "request")))
        return 64;
    if (!strcmp(argv[1], "flash")) {
        int ok = flash_supported();
        if (flash_text[0])
            write(1, flash_text, length_of(flash_text));
        if (ok)
            say("Supported.");
        return ok ? 0 : 77;
    }
    booting = !strcmp(argv[1], "boot");
    if (setgid(0) || setuid(0) || getuid() != 0)
        return 65;
    error = verify();
    if (error) {
        say(error == 2 ? "This is not an iPad1,1 on iOS 5.1.1 (9B206)."
                       : "The Nerves package is damaged; reinstall it.");
        return 70 + error;
    }
    if (!flash_supported())
        return 77;
    disk = open_nerves();
    if (disk < 0) {
        say("There is no Nerves partition. Reinstall the package (see the README).");
        return 75;
    }
    if (pread(disk, env, sizeof(env), UBOOT_ENV_OFFSET) != (long)sizeof(env) ||
        pread(disk, wifi_now, sizeof(wifi_now), WIFI_REGION_OFFSET) != (long)sizeof(wifi_now)) {
        say("The Nerves disk cannot be read.");
        return 76;
    }
    if (!uboot_env_valid(env, sizeof(env))) {
        say("No firmware is installed on the Nerves disk.");
        return 80;
    }
    if (!strcmp(argv[1], "request")) {
        const char *next = uboot_env_get(env, sizeof(env), "ipad_boot_next");
        if (!next || !next[0])
            return 0;
        say(next);
        if (uboot_env_set(env, sizeof(env), "ipad_boot_next", "") ||
            !write_checked(disk, env, sizeof(env), UBOOT_ENV_OFFSET)) {
            say("The request could not be cleared from the firmware environment.");
            return 84;
        }
        return 0;
    }
    memcpy(env_before, env, sizeof(env));
    serial_number();
    if (!uboot_env_get(env, sizeof(env), "nerves_serial_number") && serial[0])
        uboot_env_set(env, sizeof(env), "nerves_serial_number", serial);
    decision = slot_select(env, sizeof(env), &slot);
    switch (decision) {
    case SLOT_NONE:
        say("The firmware environment names no slot to start.");
        return 81;
    case SLOT_ENV_FULL:
        say("The firmware environment is full.");
        return 82;
    case SLOT_START:
        say3("Slot ", slot, ".");
        break;
    case SLOT_START_TRIAL:
        say3("Slot ", slot, ", on its trial start after an upgrade.");
        break;
    case SLOT_REVERTED:
        say3("The upgraded slot did not validate itself; back to slot ", slot, ".");
        break;
    case SLOT_NO_FALLBACK:
        say3("Slot ", slot, " did not validate itself and there is no other firmware; starting it again.");
        break;
    }
    image = boot_image(disk, slot, &image_size);
    if (!image) {
        say3("Slot ", slot, " has no valid boot image.");
        return 83;
    }
    wifi = wifi_region();
    say(wifi < 0 ? "Wi-Fi: iOS's BCM4329 firmware is missing; Nerves starts without it."
        : wifi ? "Wi-Fi: the firmware region is updated from iOS before the start."
               : "Wi-Fi: the firmware region is up to date.");
    if (!booting) {
        say("Ready.");
        return 0;
    }

    child = fork();
    if (child < 0)
        return 66;
    if (child > 0)
        return 0;
    if (setsid() < 0)
        _exit(67);
    signal(1, (void (*)(int))1);
    signal(13, (void (*)(int))1);
    log = open(LOG, 0x0001 | 0x0008 | 0x0200, 0600);
    input = open("/dev/null", 0);
    if (log < 0 || input < 0)
        _exit(68);
    dup2(input, 0);
    dup2(log, 1);
    dup2(log, 2);
    if (input > 2)
        close(input);
    if (log > 2)
        close(log);
    say3("Starting slot ", slot, ".");
    if (memcmp(env, env_before, sizeof(env)) && !write_checked(disk, env, sizeof(env), UBOOT_ENV_OFFSET)) {
        say("The firmware environment could not be written.");
        _exit(85);
    }
    if (wifi > 0)
        say(write_checked(disk, wifi_next, (unsigned long)wifi, WIFI_REGION_OFFSET)
                ? "Wi-Fi: firmware region written."
                : "Wi-Fi: the firmware region could not be written; Nerves starts without it.");
    close(disk);
    if (!write_payload(image + BOOT_IMAGE_HEADER, image_size)) {
        say("The payload could not be written to " PAYLOAD ".");
        _exit(86);
    }
    free(image);
    sync();
    {
        /* wake -> stub -> iBSS -> iBEC -> payload */
        char *args[] = {FILES "k48ap-hold", "boot", FILES "stub.bin", FILES "ibec.bin", PAYLOAD,
                        FILES "ibss.bin", 0};
        char *environment[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", 0};
        /* k48ap-hold keeps running until the wake starts Linux. It returns
         * only when it could not prepare (just after iOS's boot, iOS may be
         * too busy to give it a free 64 KiB block): then again. */
        for (int try = 1; try <= TRIES; try++) {
            int status = 0, pid = fork();
            if (pid == 0) {
                execve(args[0], args, environment);
                _exit(127);
            }
            if (pid < 0 || waitpid(pid, &status, 0) != pid)
                break;
            say(try < TRIES ? "k48ap-hold returned: again in 20 s." : "k48ap-hold returned: giving up.");
            if (try < TRIES)
                sleep(RETRY_SECONDS);
        }
    }
    _exit(69);
}
