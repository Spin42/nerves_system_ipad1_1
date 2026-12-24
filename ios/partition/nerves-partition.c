/* SPDX-License-Identifier: GPL-2.0-only */
/* nerves-partition: make room for Nerves on an iPad1,1 running iOS 5.1.1.
 *
 *   nerves-partition status              describe the disk and name the
 *                                        partition's device; writes nothing
 *   nerves-partition plan                show what "ensure" would do; writes
 *                                        nothing (also: ensure --dry-run)
 *   nerves-partition ensure --yes        make the Nerves partition if absent
 *
 * The table is the GPT that iOS's LwVM presents on /dev/rdisk0s1, in
 * 4096-byte sectors. Nerves is 1 GiB:
 *   - a partition named Nerves: nothing to do;
 *   - a 1 GiB partition named Linux: it is renamed Nerves (its contents
 *     are left to the firmware installation to replace);
 *   - otherwise Data's HFS volume is shrunk by 1 GiB, and to a whole number
 *     of LwVM chunks, with Apple's own resize request while mounted, and one entry is appended for the
 *     released range. Other partitions are left as they are.
 * The table is written backup entries, backup header, primary header,
 * primary entries, each only while all four still hold what the plan was
 * made from, and each is read back. Restart the iPad afterwards. Run as root.
 * Every command first checks that the flash is the one this system
 * supports (ios/lib/flash_profile.h); on any other it stops before it opens
 * the disk.
 *
 * Exit status: 0 done or already present, 2 usage, 10 unsupported device,
 * 11 unexpected disk layout, 16 unsupported flash (nothing was read or
 * changed), 12 not enough free space, 13 the HFS resize
 * failed or the table changed underneath (nothing else was changed), 14 the
 * table update failed part-way, 15 iOS refused the first table write
 * (nothing was changed). */
#include "flash_check.h"
#include "flash_profile.h"
#include "gpt_plan.h"

typedef unsigned long long u64;
extern int open(const char *, int, ...), close(int), fsync(int), ioctl(int, unsigned long, ...);
extern long pread(int, void *, unsigned long, long long), pwrite(int, const void *, unsigned long, long long);
extern int fsctl(const char *, unsigned long, void *, unsigned);
extern int sysctlbyname(const char *, void *, unsigned long *, void *, unsigned long);
extern int printf(const char *, ...), strcmp(const char *, const char *);
extern int memcmp(const void *, const void *, unsigned long);
extern void arc4random_buf(void *, unsigned long), sync(void);
extern int *__error(void);

#define DISK "/dev/rdisk0s1"
#define DATA_DEVICE "/dev/rdisk0s1s2"
#define DATA_MOUNT "/private/var"
#define PARTITION_NAME "Nerves"
#define RENAME_FROM "Linux"
#define PARTITION_SECTORS ((1ULL << 30) / GPT_SECTOR)
#define DKIOCGETBLOCKSIZE 0x40046418UL
#define DKIOCGETBLOCKCOUNT 0x40086419UL
#define HFSIOC_RESIZE_VOLUME 0x80086802UL
#define O_RDWR_SHLOCK (2 | 0x10)
/* Free space that must remain on Data after the shrink. */
#define RESERVE_BYTES (512ULL << 20)

static const unsigned char LINUX_FILESYSTEM[16] = {0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47,
                                                   0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4};
/* Backup entries, backup header, primary header, primary entries: the order
 * in which a new table is written. The backup positions depend on the disk.
 * iOS 5 reads the sectors around the backup copies as holes, so every
 * sector is read on its own, at the position the headers give. */
static u64 SECTORS[4] = {0, 0, GPT_PRIMARY_HEADER, GPT_PRIMARY_ENTRIES};
static const char *const SECTOR_NAMES[4] = {"backup entries", "backup header", "primary header", "primary entries"};
static unsigned char before[4][GPT_SECTOR], check[GPT_SECTOR];
static struct gpt_plan plan;

static int supported_device(void)
{
    char model[32] = {0}, build[32] = {0};
    unsigned long ml = sizeof(model) - 1, bl = sizeof(build) - 1;
    if (sysctlbyname("hw.machine", model, &ml, 0, 0) || sysctlbyname("kern.osversion", build, &bl, 0, 0))
        return 0;
    if (strcmp(model, "iPad1,1") || strcmp(build, "9B206")) {
        printf("unsupported: this is %s on build %s; only iPad1,1 on iOS 5.1.1 (9B206) is supported\n", model,
               build);
        return 0;
    }
    return 1;
}

static int read_sector(int fd, unsigned char *sector, u64 number)
{
    if (pread(fd, sector, GPT_SECTOR, (long long)(number * GPT_SECTOR)) == GPT_SECTOR)
        return 1;
    printf("cannot read GPT sector %llu (errno %d)\n", number, *__error());
    return 0;
}

/* Reads the four GPT sectors, finding the backup copies through the headers. */
static int read_table(int fd)
{
    unsigned size = 0;
    u64 count = 0;
    if (ioctl(fd, DKIOCGETBLOCKSIZE, &size) || ioctl(fd, DKIOCGETBLOCKCOUNT, &count) || size != GPT_SECTOR) {
        printf("unsupported: %s has %llu sectors of %u bytes; expected %u-byte sectors\n", DISK, count, size,
               GPT_SECTOR);
        return 0;
    }
    if (!read_sector(fd, before[2], GPT_PRIMARY_HEADER) || !read_sector(fd, before[3], GPT_PRIMARY_ENTRIES))
        return 0;
    SECTORS[1] = gpt_backup_header_sector(before[2], count);
    if (!SECTORS[1]) {
        printf("unexpected: sector 1 does not hold a partition table for a disk of %llu sectors\n", count);
        return 0;
    }
    if (!read_sector(fd, before[1], SECTORS[1]))
        return 0;
    SECTORS[0] = gpt_backup_entries_sector(before[1]);
    if (!SECTORS[0]) {
        printf("unexpected: the backup partition table header is not valid\n");
        return 0;
    }
    return read_sector(fd, before[0], SECTORS[0]);
}

struct hfs_size {
    u64 block, total, free;
};
static int read_hfs(struct hfs_size *hfs)
{
    static unsigned char sector[GPT_SECTOR];
    const unsigned char *h = sector + 1024;
    int fd = open(DATA_DEVICE, 0);
    long n = fd < 0 ? -1 : pread(fd, sector, sizeof(sector), 0);
    if (fd >= 0)
        close(fd);
    if (n != sizeof(sector) || h[0] != 'H' || (h[1] != 'X' && h[1] != '+')) {
        printf("cannot read the HFS volume header of %s\n", DATA_DEVICE);
        return 0;
    }
    hfs->block = (u64)h[40] << 24 | h[41] << 16 | h[42] << 8 | h[43];
    hfs->total = (u64)h[44] << 24 | h[45] << 16 | h[46] << 8 | h[47];
    hfs->free = (u64)h[48] << 24 | h[49] << 16 | h[50] << 8 | h[51];
    return 1;
}

static void describe(const struct gpt_table *t)
{
    for (unsigned i = 0; i < t->entries; ++i)
        printf("partition %u: %-8s sectors %llu..%llu  %llu MiB\n", i + 1, t->entry[i].name, t->entry[i].first,
               t->entry[i].last, (t->entry[i].last + 1 - t->entry[i].first) * GPT_SECTOR >> 20);
}

/* Writes the plan's four sectors over the table read before. */
static int write_table(int fd)
{
    const unsigned char *after[4] = {plan.backup_entries, plan.backup_header, plan.primary_header,
                                     plan.primary_entries};
    for (unsigned i = 0; i < 4; ++i)
        if (!read_sector(fd, check, SECTORS[i]) || memcmp(check, before[i], GPT_SECTOR)) {
            printf("the partition table changed underneath; it was not written\n");
            return 13;
        }
    for (unsigned i = 0; i < 4; ++i) {
        long n = pwrite(fd, after[i], GPT_SECTOR, (long long)(SECTORS[i] * GPT_SECTOR));
        if (n != GPT_SECTOR) {
            printf("write of the %s (sector %llu) returned %ld (errno %d)\n", SECTOR_NAMES[i], SECTORS[i], n,
                   *__error());
            if (!i) {
                printf("iOS refused the partition table write; nothing was changed\n");
                return 15;
            }
            printf("the partition table update stopped after %u of 4 sectors\n", i);
            return 14;
        }
        printf("wrote the %s (sector %llu)\n", SECTOR_NAMES[i], SECTORS[i]);
    }
    if (fsync(fd))
        printf("fsync of %s failed (errno %d)\n", DISK, *__error());
    for (unsigned i = 0; i < 4; ++i) {
        if (!read_sector(fd, check, SECTORS[i]))
            return 14;
        if (memcmp(check, after[i], GPT_SECTOR)) {
            printf("the %s (sector %llu) does not read back as written: %s\n", SECTOR_NAMES[i], SECTORS[i],
                   !memcmp(check, before[i], GPT_SECTOR) ? "it reads as before" : "it reads as something else");
            return 14;
        }
        printf("read back the %s: as written\n", SECTOR_NAMES[i]);
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct gpt_table table;
    struct gpt_request request = {.name = PARTITION_NAME, .sectors = PARTITION_SECTORS};
    struct hfs_size hfs = {0, 0, 0};
    enum gpt_error error;
    u64 data_bytes_before = 0, data_bytes_after = 0, mib = PARTITION_SECTORS * GPT_SECTOR >> 20;
    int status = argc == 2 && !strcmp(argv[1], "status");
    int planning = (argc == 2 && !strcmp(argv[1], "plan")) ||
                   (argc == 3 && !strcmp(argv[1], "ensure") && !strcmp(argv[2], "--dry-run"));
    int ensure = argc == 3 && !strcmp(argv[1], "ensure") && !strcmp(argv[2], "--yes");
    int fd, rename = 0, result;

    if (!status && !planning && !ensure) {
        printf("usage: nerves-partition status | plan | ensure --dry-run | ensure --yes\n");
        return 2;
    }
    if (!supported_device())
        return 10;
    {
        static char flash[FLASH_TEXT_MAX];
        char why[256];
        if (flash_read(flash, sizeof(flash))) {
            printf("iOS does not describe its flash (no IOFlashStorageDevice); nothing was done\n");
            return 16;
        }
        if (flash_check(flash, FLASH_PROFILE, why, sizeof(why))) {
            printf("this iPad's flash is not the one this system supports; nothing was done\n%s\n", why);
            return 16;
        }
    }
    /* iOS refuses a plain read-write open of this in-use device (EBUSY);
     * it grants one that takes a shared lock. */
    fd = open(DISK, ensure ? O_RDWR_SHLOCK : 0);
    if (fd < 0) {
        printf("cannot open %s (errno %d); run as root\n", DISK, *__error());
        return 10;
    }
    if (!read_table(fd))
        return 10;
    error = gpt_read(before[2], before[3], before[0], before[1], &table);
    if (error) {
        printf("unexpected: %s\n", gpt_error_text(error));
        return 11;
    }
    describe(&table);
    printf("LwVM chunk: %llu MiB\n", gpt_chunk_sectors(before[2]) * GPT_SECTOR >> 20);
    for (unsigned i = 0; i < table.entries; ++i)
        if (!strcmp(table.entry[i].name, PARTITION_NAME)) {
            printf("present: the %s partition already exists\n", PARTITION_NAME);
            /* iOS names the partitions of this disk in table order. */
            printf("device: %ss%u\n", DISK, i + 1);
            return 0;
        }
    if (status) {
        printf("absent: no %s partition\n", PARTITION_NAME);
        return 0;
    }

    for (unsigned i = 0; i < 16; ++i)
        request.type_guid[i] = LINUX_FILESYSTEM[i];
    arc4random_buf(request.unique_guid, 16);
    request.unique_guid[7] = (request.unique_guid[7] & 0x0f) | 0x40; /* version 4 */
    request.unique_guid[8] = (request.unique_guid[8] & 0x3f) | 0x80;

    error = gpt_plan_rename(before[2], before[3], before[0], before[1], RENAME_FROM, &request, &plan);
    if (error == GPT_OK) {
        rename = 1;
        printf("plan: rename the %llu MiB %s partition (sectors %llu..%llu) to %s; its contents will be "
               "replaced by the firmware\n", mib, RENAME_FROM, plan.new_first, plan.new_last, PARTITION_NAME);
    } else if (error != GPT_NOT_FOUND) {
        printf("unexpected: the %s partition cannot become %s: %s\n", RENAME_FROM, PARTITION_NAME,
               gpt_error_text(error));
        return 11;
    } else {
        error = gpt_plan_append(before[2], before[3], before[0], before[1], &request, &plan);
        if (error) {
            printf("unexpected: %s\n", gpt_error_text(error));
            return 11;
        }
        if (!read_hfs(&hfs))
            return 11;
        printf("Data filesystem: %llu MiB, %llu MiB free\n", hfs.total * hfs.block >> 20,
               hfs.free * hfs.block >> 20);
        data_bytes_before = (plan.data_last_before + 1 - plan.data_first) * GPT_SECTOR;
        data_bytes_after = (plan.data_last_after + 1 - plan.data_first) * GPT_SECTOR;
        if (hfs.total * hfs.block != data_bytes_before && hfs.total * hfs.block != data_bytes_after) {
            printf("unexpected: the Data filesystem does not fill its partition\n");
            return 11;
        }
        printf("plan: shrink Data %llu MiB -> %llu MiB, new %s partition %llu MiB at sectors %llu..%llu\n",
               data_bytes_before >> 20, data_bytes_after >> 20, PARTITION_NAME, mib, plan.new_first,
               plan.new_last);
        if (hfs.total * hfs.block == data_bytes_before && hfs.free * hfs.block < (mib << 20) + RESERVE_BYTES) {
            printf("not enough free space on Data: need %llu MiB free\n", mib + (RESERVE_BYTES >> 20));
            return 12;
        }
    }
    if (planning) {
        printf("nothing was written\n");
        return 0;
    }

    if (!rename && hfs.total * hfs.block == data_bytes_before) {
        u64 target = data_bytes_after;
        printf("resizing the mounted Data filesystem...\n");
        if (fsctl(DATA_MOUNT, HFSIOC_RESIZE_VOLUME, &target, 0)) {
            printf("the HFS resize was refused (errno %d); nothing else was changed\n", *__error());
            return 13;
        }
        sync();
        if (!read_hfs(&hfs) || hfs.total * hfs.block != data_bytes_after) {
            printf("the HFS volume does not report the new size; the partition table was not touched\n");
            return 13;
        }
    } else if (!rename) {
        printf("the Data filesystem already has the reduced size; continuing with the partition table\n");
    }
    result = write_table(fd);
    if (result)
        return result;
    close(fd);
    sync();
    /* What a fresh open of the disk now presents. */
    fd = open(DISK, 0);
    if (fd >= 0 && read_sector(fd, check, GPT_PRIMARY_HEADER) && read_sector(fd, before[3], GPT_PRIMARY_ENTRIES))
        printf("a fresh open of %s %s\n", DISK,
               gpt_find(check, before[3], PARTITION_NAME) ? "finds the Nerves partition"
                                                          : "does not find the Nerves partition yet");
    if (fd >= 0)
        close(fd);
    printf("done: restart the iPad once; the %s partition is then /dev/disk0s1s%u\n", PARTITION_NAME,
           rename ? gpt_find(plan.primary_header, plan.primary_entries, PARTITION_NAME) : table.entries + 1);
    return 0;
}
