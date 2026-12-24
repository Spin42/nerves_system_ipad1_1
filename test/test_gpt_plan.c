/* SPDX-License-Identifier: GPL-2.0-only */
/* Host tests for the GPT planner. With three path arguments, also plans on
 * the table an iPad1,1 presents on /dev/rdisk0s1: its sectors 0 to 5, its
 * backup header and its backup entry array, as captured with dd bs=4096. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ios/partition/gpt_plan.h"

static const unsigned char LINUX_TYPE[16] = {0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47,
                                             0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4};
static unsigned char ph[GPT_SECTOR], pe[GPT_SECTOR], be[GPT_SECTOR], bh[GPT_SECTOR];

static unsigned crc32(const unsigned char *p, unsigned n)
{
    unsigned crc = ~0u;
    while (n--) {
        crc ^= *p++;
        for (int b = 0; b < 8; ++b) crc = crc >> 1 ^ (0xedb88320u & -(crc & 1));
    }
    return ~crc;
}
static void put(unsigned char *p, unsigned long long v, int n) { while (n--) { *p++ = (unsigned char)v; v >>= 8; } }

static void entry(unsigned char *e, unsigned char tag, unsigned long long first, unsigned long long last,
                  const char *name)
{
    memset(e, 0, GPT_ENTRY);
    memset(e, 0x40 + tag, 16);
    memset(e + 16, 0x80 + tag, 16);
    put(e + 32, first, 8);
    put(e + 40, last, 8);
    for (unsigned i = 0; name[i]; ++i) e[56 + 2 * i] = (unsigned char)name[i];
}
/* The disk the synthetic tables describe, laid out as iOS 5's LwVM does:
 * the backup entry array five sectors before the end, the backup header in
 * the last sector. */
static unsigned long long disk_sectors = 3891211, chunk;
#define GPT_BACKUP_HEADER (disk_sectors - 1)
#define GPT_BACKUP_ENTRIES (disk_sectors - 5)
static void header(unsigned char *h, unsigned long long self, unsigned long long alt, unsigned long long entries,
                   unsigned count)
{
    memset(h, 0, GPT_SECTOR);
    memcpy(h, "EFI PART", 8);
    put(h + 8, 1, 4);
    put(h + 12, 92, 4);
    put(h + 24, self, 8);
    put(h + 32, alt, 8);
    put(h + 40, 6, 8);
    put(h + 48, GPT_BACKUP_ENTRIES - 1, 8);
    memset(h + 56, 0x11, 16);
    put(h + 72, entries, 8);
    put(h + 80, count, 4);
    put(h + 84, GPT_ENTRY, 4);
    put(h + 88, crc32(pe, count * GPT_ENTRY), 4);
    put(h + 16, crc32(h, 92), 4);
}
static void headers(unsigned count)
{
    memcpy(be, pe, sizeof(be));
    header(ph, GPT_PRIMARY_HEADER, GPT_BACKUP_HEADER, GPT_PRIMARY_ENTRIES, count);
    header(bh, GPT_BACKUP_HEADER, GPT_PRIMARY_HEADER, GPT_BACKUP_ENTRIES, count);
}
/* System, then Data. */
#define DATA_FIRST 271818ULL
static void stock(unsigned long long data_last)
{
    memset(pe, 0, sizeof(pe));
    entry(pe, 1, 6, DATA_FIRST - 1, "System");
    entry(pe + GPT_ENTRY, 2, DATA_FIRST, data_last, "Data");
    headers(2);
}

static void synthetic(void)
{
    static struct gpt_plan plan;
    struct gpt_table table;
    struct gpt_request request = {.name = "Nerves"};
    unsigned long long aligned_last, low_last;
    stock(DATA_FIRST + 1000);
    chunk = gpt_chunk_sectors(ph);
    assert(chunk && !(chunk & (chunk - 1)) && (chunk << 10) >= disk_sectors && (chunk << 9) < disk_sectors);
    aligned_last = DATA_FIRST + (disk_sectors - DATA_FIRST - 16) / chunk * chunk - 1;
    request.sectors = (1ULL << 30) / GPT_SECTOR;
    memcpy(request.type_guid, LINUX_TYPE, 16);
    memset(request.unique_guid, 0xc3, 16);

    stock(aligned_last);
    assert(gpt_read(ph, pe, be, bh, &table) == GPT_OK && table.entries == 2);
    assert(!strcmp(table.entry[1].name, "Data") && table.entry[1].last == aligned_last);
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_OK);
    assert(plan.new_last == aligned_last && plan.new_first == aligned_last + 1 - request.sectors);
    assert(plan.data_last_after + 1 == plan.new_first);
    assert((plan.data_last_after + 1 - DATA_FIRST) % chunk == 0);
    /* The planned table is itself a valid table with the new partition last. */
    assert(gpt_read(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                    &table) == GPT_OK);
    assert(table.entries == 3 && !strcmp(table.entry[2].name, "Nerves"));
    assert(table.entry[2].first == plan.new_first && table.entry[1].last == plan.data_last_after);
    /* System and everything in Data's entry except its end are untouched. */
    assert(!memcmp(plan.primary_entries, pe, GPT_ENTRY + 40));
    assert(!memcmp(plan.primary_entries + GPT_ENTRY + 48, pe + GPT_ENTRY + 48, 80));
    /* Planning again on the result is refused. */
    assert(gpt_plan_append(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                           &request, &plan) == GPT_ALREADY_PRESENT);

    /* Rejections: single-bit header or entry changes, every copy. */
    stock(aligned_last);
    for (unsigned copy = 0; copy < 4; ++copy) {
        unsigned char *sector = copy == 0 ? ph : copy == 1 ? pe : copy == 2 ? be : bh;
        for (unsigned bit = 0; bit < 8 * 256; bit += 7) {
            sector[bit / 8] ^= 1 << bit % 8;
            assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) != GPT_OK);
            sector[bit / 8] ^= 1 << bit % 8;
        }
    }
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_OK);
    request.sectors += 1;
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_BAD_REQUEST);
    request.sectors = chunk >> 1;
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_BAD_REQUEST);
    request.sectors = 0;
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_BAD_REQUEST);
    request.sectors = (aligned_last + 1 - DATA_FIRST) / chunk / 2 * chunk + chunk; /* more than half of Data */
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_BAD_REQUEST);
    request.sectors = (1ULL << 30) / GPT_SECTOR;
    request.name = "Data";
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_ALREADY_PRESENT);
    request.name = "Nerves";

    /* Data ending with part of a chunk, as iOS makes it: that part is given up, no more. */
    const unsigned long long parts[] = {1, chunk / 2, chunk - 1};
    for (unsigned i = 0; i < 3; ++i) {
        unsigned long long last = aligned_last - chunk + parts[i];
        stock(last);
        assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_OK);
        assert(plan.new_last == last - parts[i] && plan.new_last + 1 - plan.new_first == request.sectors);
        assert(plan.new_first == plan.data_last_after + 1 && (plan.new_first - DATA_FIRST) % chunk == 0);
        assert(gpt_read(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                        &table) == GPT_OK && table.entries == 3);
        assert(table.entry[1].last == plan.data_last_after && table.entry[2].last == plan.new_last);
        assert(!memcmp(plan.primary_entries, pe, GPT_ENTRY + 40));
        assert(!memcmp(plan.primary_entries + GPT_ENTRY + 48, pe + GPT_ENTRY + 48, 80));
    }

    /* Other partitions after Data, in any number, are carried over unchanged. */
    low_last = aligned_last - 16 * chunk;
    for (unsigned others = 1; others <= GPT_MAX_ENTRIES - 2; ++others) {
        stock(low_last);
        for (unsigned i = 0; i < others; ++i)
            entry(pe + (2 + i) * GPT_ENTRY, 3 + i, low_last + 1 + i * chunk, low_last + (i + 1) * chunk,
                  i ? "Other" : "Swap");
        headers(2 + others);
        assert(gpt_read(ph, pe, be, bh, &table) == GPT_OK && table.entries == 2 + others);
        if (2 + others == GPT_MAX_ENTRIES) {
            assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_UNEXPECTED_LAYOUT);
            break;
        }
        assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_OK);
        assert(!memcmp(plan.primary_entries + 2 * GPT_ENTRY, pe + 2 * GPT_ENTRY, others * GPT_ENTRY));
        assert(gpt_read(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                        &table) == GPT_OK);
        assert(table.entries == 3 + others && !strcmp(table.entry[2 + others].name, "Nerves"));
        assert(table.entry[2 + others].last == low_last && table.entry[1].last + 1 == table.entry[2 + others].first);
    }
    /* The partition to shrink must be the second one and be named Data. */
    stock(aligned_last);
    entry(pe + GPT_ENTRY, 2, DATA_FIRST, aligned_last, "Other");
    headers(2);
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_UNEXPECTED_LAYOUT);
    /* Overlapping entries are not a table to build on. */
    stock(aligned_last);
    entry(pe + 2 * GPT_ENTRY, 3, aligned_last - 5, aligned_last + chunk, "Linux");
    headers(3);
    assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_BAD_ENTRIES);

    /* Renaming: a Linux partition of the requested size becomes Nerves. */
    low_last = aligned_last - request.sectors - chunk;
    stock(low_last);
    entry(pe + 2 * GPT_ENTRY, 3, low_last + 1, low_last + request.sectors, "Linux");
    headers(3);
    assert(gpt_plan_rename(ph, pe, be, bh, "Linux", &request, &plan) == GPT_OK);
    assert(plan.new_first == low_last + 1 && plan.new_last == low_last + request.sectors);
    assert(plan.data_last_after == plan.data_last_before && plan.data_last_before == low_last);
    assert(!memcmp(plan.primary_entries, pe, 2 * GPT_ENTRY));
    assert(!memcmp(plan.primary_entries + 2 * GPT_ENTRY, LINUX_TYPE, 16));
    assert(!memcmp(plan.primary_entries + 2 * GPT_ENTRY + 16, pe + 2 * GPT_ENTRY + 16, 40));
    assert(gpt_read(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                    &table) == GPT_OK);
    assert(table.entries == 3 && !strcmp(table.entry[2].name, "Nerves"));
    assert(gpt_find(plan.primary_header, plan.primary_entries, "Nerves") == 3);
    assert(gpt_find(plan.primary_header, plan.primary_entries, "Linux") == 0);
    assert(gpt_plan_rename(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                           "Linux", &request, &plan) == GPT_ALREADY_PRESENT);
    assert(gpt_plan_rename(ph, pe, be, bh, "Swap", &request, &plan) == GPT_NOT_FOUND);
    request.sectors += chunk;
    assert(gpt_plan_rename(ph, pe, be, bh, "Linux", &request, &plan) == GPT_BAD_REQUEST);
    request.sectors -= chunk;
    assert(gpt_plan_rename(ph, pe, be, bh, "Data", &request, &plan) == GPT_UNEXPECTED_LAYOUT);
    /* A longer old name leaves no characters behind. */
    stock(low_last);
    entry(pe + 2 * GPT_ENTRY, 3, low_last + 1, low_last + request.sectors, "Linux-longer-name");
    headers(3);
    assert(gpt_plan_rename(ph, pe, be, bh, "Linux-longer-name", &request, &plan) == GPT_OK);
    assert(gpt_find(plan.primary_header, plan.primary_entries, "Nerves") == 3);

    /* The backup copies are found through the headers. */
    stock(aligned_last);
    assert(gpt_backup_header_sector(ph, disk_sectors) == disk_sectors - 1);
    assert(gpt_backup_header_sector(ph, disk_sectors + 1) == 0);
    assert(gpt_backup_header_sector(bh, disk_sectors) == 0);
    assert(gpt_backup_entries_sector(bh) == disk_sectors - 5);
    assert(gpt_backup_entries_sector(ph) == 0);
    assert(gpt_find(ph, pe, "Data") == 2 && gpt_find(ph, pe, "System") == 1 && gpt_find(ph, pe, "Nerves") == 0);
    pe[5] ^= 1;
    assert(gpt_find(ph, pe, "Data") == 0);
}

static void load(const char *path, unsigned char *out, unsigned long skip)
{
    static unsigned char all[3 * GPT_SECTOR];
    FILE *f = fopen(path, "rb");
    assert(f && fread(all, 1, skip + GPT_SECTOR, f) == skip + GPT_SECTOR);
    fclose(f);
    memcpy(out, all + skip, GPT_SECTOR);
}

int main(int argc, char **argv)
{
    /* 16, 32 and 64 GB of 4096-byte sectors. */
    static const unsigned long long sizes[] = {3891211, 7782423, 15564847};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        disk_sectors = sizes[i];
        synthetic();
    }
    puts("gpt_plan: synthetic tables on three disk sizes: append, rename, re-read, rejections and lookup passed");

    if (argc == 4) {
        static struct gpt_plan plan;
        struct gpt_table table;
        struct gpt_request request = {.name = "Nerves", .sectors = (1ULL << 30) / GPT_SECTOR};
        unsigned long long chunk_sectors;
        memcpy(request.type_guid, LINUX_TYPE, 16);
        memset(request.unique_guid, 0x5a, 16);
        load(argv[1], ph, GPT_SECTOR);
        load(argv[1], pe, 2 * GPT_SECTOR);
        load(argv[2], bh, 0);
        load(argv[3], be, 0);
        assert(gpt_backup_header_sector(ph, 3891211) == 3891210 && gpt_backup_entries_sector(bh) == 3891206);
        assert(gpt_read(ph, pe, be, bh, &table) == GPT_OK && table.entries == 3);
        assert(!strcmp(table.entry[0].name, "System") && !strcmp(table.entry[1].name, "Data") &&
               !strcmp(table.entry[2].name, "Linux"));
        chunk_sectors = gpt_chunk_sectors(ph);
        assert(chunk_sectors == (16 << 20) / GPT_SECTOR);
        assert(gpt_find(ph, pe, "Linux") == 3 && gpt_find(ph, pe, "Nerves") == 0);
        /* This iPad: the 1 GiB Linux partition becomes Nerves. */
        assert(gpt_plan_rename(ph, pe, be, bh, "Linux", &request, &plan) == GPT_OK);
        assert(plan.new_first == table.entry[2].first && plan.new_last == table.entry[2].last);
        assert(!memcmp(plan.primary_entries, pe, 2 * GPT_ENTRY + 56));
        assert(!memcmp(plan.primary_header + 92, ph + 92, GPT_SECTOR - 92));
        assert(!memcmp(plan.primary_header, ph, 16) && !memcmp(plan.primary_header + 20, ph + 20, 68));
        assert(!memcmp(plan.backup_header, bh, 16) && !memcmp(plan.backup_header + 20, bh + 20, 68));
        assert(gpt_read(plan.primary_header, plan.primary_entries, plan.backup_entries, plan.backup_header,
                        &table) == GPT_OK && table.entries == 3 && !strcmp(table.entry[2].name, "Nerves"));
        printf("gpt_plan: device table: Linux %llu..%llu renamed Nerves; only its name and the CRCs change\n",
               plan.new_first, plan.new_last);
        /* Without that partition, Data would be shrunk instead. */
        assert(gpt_plan_append(ph, pe, be, bh, &request, &plan) == GPT_OK);
        assert(plan.data_last_before == 3626441 && plan.new_last == 3626441 &&
               plan.data_last_after + 1 + request.sectors == 3626442);
        assert(!((plan.data_last_after + 1 - plan.data_first) & (chunk_sectors - 1)));
        printf("gpt_plan: device table: shrinking Data instead would put Nerves at %llu..%llu\n",
               plan.new_first, plan.new_last);
    }
    return 0;
}
