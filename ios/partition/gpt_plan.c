/* SPDX-License-Identifier: GPL-2.0-only */
#include "gpt_plan.h"

static unsigned le32(const unsigned char *p)
{
    return p[0] | p[1] << 8 | p[2] << 16 | (unsigned)p[3] << 24;
}
static unsigned long long le64(const unsigned char *p)
{
    return le32(p) | (unsigned long long)le32(p + 4) << 32;
}
static void put32(unsigned char *p, unsigned v)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i));
}
static void put64(unsigned char *p, unsigned long long v)
{
    for (unsigned i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i));
}
static void copy(unsigned char *dst, const unsigned char *src, unsigned n)
{
    while (n--) *dst++ = *src++;
}
static int same(const unsigned char *a, const unsigned char *b, unsigned n)
{
    while (n--) if (*a++ != *b++) return 0;
    return 1;
}
static int zero(const unsigned char *p, unsigned n)
{
    while (n--) if (*p++) return 0;
    return 1;
}
static unsigned crc32(const unsigned char *p, unsigned n)
{
    unsigned crc = 0xffffffffu;
    while (n--) {
        crc ^= *p++;
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = crc >> 1 ^ (0xedb88320u & -(crc & 1));
    }
    return ~crc;
}

enum { H_CRC = 16, H_SELF = 24, H_ALT = 32, H_FIRST = 40, H_LAST = 48, H_ENTRIES = 72,
       H_COUNT = 80, H_ENTRY_SIZE = 84, H_ENTRIES_CRC = 88, H_SIZE = 92 };

static unsigned header_crc(const unsigned char *header)
{
    unsigned char h[H_SIZE];
    copy(h, header, H_SIZE);
    put32(h + H_CRC, 0);
    return crc32(h, H_SIZE);
}

/* A header that describes itself correctly, wherever it is. */
static int header_valid(const unsigned char *h)
{
    static const unsigned char signature[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};
    /* iOS writes revision 1 here, not the 0x00010000 of the UEFI specification. */
    return same(h, signature, 8) && le32(h + 8) == 1 && le32(h + 12) == H_SIZE &&
           header_crc(h) == le32(h + H_CRC) && le32(h + H_ENTRY_SIZE) == GPT_ENTRY &&
           zero(h + H_SIZE, GPT_SECTOR - H_SIZE);
}

static int header_ok(const unsigned char *h, unsigned long long self, unsigned long long alt,
                     unsigned long long entries)
{
    return header_valid(h) && le64(h + H_SELF) == self && le64(h + H_ALT) == alt && le64(h + H_ENTRIES) == entries;
}

unsigned long long gpt_backup_header_sector(const unsigned char primary_header[GPT_SECTOR],
                                            unsigned long long disk_sectors)
{
    unsigned long long alt = le64(primary_header + H_ALT);
    if (!header_valid(primary_header) || le64(primary_header + H_SELF) != GPT_PRIMARY_HEADER ||
        le64(primary_header + H_ENTRIES) != GPT_PRIMARY_ENTRIES || !disk_sectors || alt != disk_sectors - 1 ||
        le64(primary_header + H_LAST) >= alt)
        return 0;
    return alt;
}

unsigned long long gpt_backup_entries_sector(const unsigned char backup_header[GPT_SECTOR])
{
    unsigned long long entries = le64(backup_header + H_ENTRIES);
    if (!header_valid(backup_header) || le64(backup_header + H_ALT) != GPT_PRIMARY_HEADER ||
        entries <= le64(backup_header + H_LAST) || entries >= le64(backup_header + H_SELF))
        return 0;
    return entries;
}

unsigned long long gpt_chunk_sectors(const unsigned char primary_header[GPT_SECTOR])
{
    /* LwVM's chunk is the smallest power of two of bytes that cuts the disk
     * into at most 1024 chunks. The disk's size here is the virtual one,
     * a few chunks short of LwVM's media size, which gives the same power
     * of two unless the media is within a few chunks of one. */
    unsigned long long bytes = (le64(primary_header + H_ALT) + 1) * GPT_SECTOR, chunk = GPT_SECTOR;
    if (!header_valid(primary_header) || le64(primary_header + H_SELF) != GPT_PRIMARY_HEADER)
        return 0;
    while ((chunk << 10) < bytes)
        chunk <<= 1;
    return chunk / GPT_SECTOR;
}

static void view(const unsigned char *e, struct gpt_entry_view *out)
{
    unsigned i;
    out->first = le64(e + 32);
    out->last = le64(e + 40);
    for (i = 0; i < 36; ++i) {
        unsigned c = e[56 + 2 * i] | e[57 + 2 * i] << 8;
        if (!c) break;
        out->name[i] = c >= 32 && c < 127 ? (char)c : '?';
    }
    out->name[i] = 0;
}

static int name_is(const struct gpt_entry_view *e, const char *name)
{
    const char *p = e->name;
    while (*p && *p == *name) { ++p; ++name; }
    return !*p && !*name;
}

enum gpt_error gpt_read(const unsigned char primary_header[GPT_SECTOR],
                        const unsigned char primary_entries[GPT_SECTOR],
                        const unsigned char backup_entries[GPT_SECTOR],
                        const unsigned char backup_header[GPT_SECTOR],
                        struct gpt_table *table)
{
    unsigned count, used;
    unsigned long long backup = le64(primary_header + H_ALT);
    if (!header_ok(primary_header, GPT_PRIMARY_HEADER, backup, GPT_PRIMARY_ENTRIES) ||
        !gpt_backup_entries_sector(backup_header) ||
        !header_ok(backup_header, backup, GPT_PRIMARY_HEADER, gpt_backup_entries_sector(backup_header)) ||
        le64(primary_header + H_LAST) >= gpt_backup_entries_sector(backup_header))
        return GPT_BAD_HEADER;
    count = le32(primary_header + H_COUNT);
    used = count * GPT_ENTRY;
    if (count < 1 || count > GPT_MAX_ENTRIES || le32(backup_header + H_COUNT) != count ||
        !same(primary_header + H_FIRST, backup_header + H_FIRST, 16) ||
        !same(primary_header + 56, backup_header + 56, 16) ||
        !same(primary_entries, backup_entries, GPT_SECTOR) ||
        !zero(primary_entries + used, GPT_SECTOR - used) ||
        crc32(primary_entries, used) != le32(primary_header + H_ENTRIES_CRC) ||
        le32(backup_header + H_ENTRIES_CRC) != le32(primary_header + H_ENTRIES_CRC))
        return GPT_BAD_ENTRIES;
    table->entries = count;
    for (unsigned i = 0; i < count; ++i) {
        const unsigned char *e = primary_entries + i * GPT_ENTRY;
        view(e, &table->entry[i]);
        if (zero(e, 16) || table->entry[i].first > table->entry[i].last ||
            table->entry[i].first < le64(primary_header + H_FIRST) ||
            table->entry[i].last > le64(primary_header + H_LAST))
            return GPT_BAD_ENTRIES;
        /* Entries need not be in disk order, but none may overlap. */
        for (unsigned j = 0; j < i; ++j)
            if (table->entry[i].first <= table->entry[j].last && table->entry[j].first <= table->entry[i].last)
                return GPT_BAD_ENTRIES;
    }
    return GPT_OK;
}

unsigned gpt_find(const unsigned char primary_header[GPT_SECTOR], const unsigned char primary_entries[GPT_SECTOR],
                  const char *name)
{
    struct gpt_entry_view entry;
    unsigned count = le32(primary_header + H_COUNT);
    if (!header_valid(primary_header) || le64(primary_header + H_SELF) != GPT_PRIMARY_HEADER ||
        le64(primary_header + H_ENTRIES) != GPT_PRIMARY_ENTRIES || count < 1 || count > GPT_MAX_ENTRIES ||
        crc32(primary_entries, count * GPT_ENTRY) != le32(primary_header + H_ENTRIES_CRC))
        return 0;
    for (unsigned i = 0; i < count; ++i) {
        view(primary_entries + i * GPT_ENTRY, &entry);
        if (name_is(&entry, name))
            return i + 1;
    }
    return 0;
}

static int request_valid(const struct gpt_request *request, unsigned long long chunk, unsigned *name_length)
{
    unsigned n = 0;
    while (request->name[n]) {
        if (request->name[n] < 32 || request->name[n] > 126 || ++n > 36)
            return 0;
    }
    *name_length = n;
    return n && chunk && request->sectors && !(request->sectors & (chunk - 1)) && !zero(request->type_guid, 16);
}

/* Both headers and entry arrays from new primary entries, count entries. */
static void finish(const unsigned char primary_header[GPT_SECTOR], const unsigned char backup_header[GPT_SECTOR],
                   unsigned count, struct gpt_plan *plan)
{
    unsigned crc = crc32(plan->primary_entries, count * GPT_ENTRY);
    copy(plan->backup_entries, plan->primary_entries, GPT_SECTOR);
    copy(plan->primary_header, primary_header, GPT_SECTOR);
    copy(plan->backup_header, backup_header, GPT_SECTOR);
    put32(plan->primary_header + H_COUNT, count);
    put32(plan->backup_header + H_COUNT, count);
    put32(plan->primary_header + H_ENTRIES_CRC, crc);
    put32(plan->backup_header + H_ENTRIES_CRC, crc);
    put32(plan->primary_header + H_CRC, header_crc(plan->primary_header));
    put32(plan->backup_header + H_CRC, header_crc(plan->backup_header));
}

static void set_name(unsigned char *entry, const char *name, unsigned length)
{
    for (unsigned i = 0; i < 72; ++i)
        entry[56 + i] = 0;
    for (unsigned i = 0; i < length; ++i)
        entry[56 + 2 * i] = (unsigned char)name[i];
}

enum gpt_error gpt_plan_append(const unsigned char primary_header[GPT_SECTOR],
                               const unsigned char primary_entries[GPT_SECTOR],
                               const unsigned char backup_entries[GPT_SECTOR],
                               const unsigned char backup_header[GPT_SECTOR],
                               const struct gpt_request *request, struct gpt_plan *plan)
{
    struct gpt_table table;
    unsigned char *entry;
    unsigned name_length, count;
    unsigned long long chunk = gpt_chunk_sectors(primary_header), tail;
    enum gpt_error error = gpt_read(primary_header, primary_entries, backup_entries, backup_header, &table);
    if (error)
        return error;
    for (unsigned i = 0; i < table.entries; ++i)
        if (name_is(&table.entry[i], request->name))
            return GPT_ALREADY_PRESENT;
    /* iOS mounts the second partition as Data; that is the one to shrink. */
    if (table.entries < 2 || table.entries == GPT_MAX_ENTRIES || !name_is(&table.entry[1], "Data"))
        return GPT_UNEXPECTED_LAYOUT;
    count = table.entries;
    if (!request_valid(request, chunk, &name_length) || zero(request->unique_guid, 16))
        return GPT_BAD_REQUEST;
    for (unsigned i = 0; i < count; ++i)
        if (same(request->unique_guid, primary_entries + i * GPT_ENTRY + 16, 16))
            return GPT_BAD_REQUEST;
    plan->data_first = table.entry[1].first;
    plan->data_last_before = table.entry[1].last;
    /* iOS makes Data run to the end of the disk, part of a chunk included. A partition after it
     * must start on a chunk of Data's, so that part stays unused, past the new one. */
    tail = (plan->data_last_before + 1 - plan->data_first) & (chunk - 1);
    /* Leave Data at least as large as the partition taken from it. */
    if (request->sectors > (plan->data_last_before + 1 - plan->data_first - tail) >> 1)
        return GPT_BAD_REQUEST;
    plan->data_last_after = plan->data_last_before - tail - request->sectors;
    plan->new_first = plan->data_last_after + 1;
    plan->new_last = plan->data_last_after + request->sectors;

    copy(plan->primary_entries, primary_entries, GPT_SECTOR);
    put64(plan->primary_entries + GPT_ENTRY + 40, plan->data_last_after);
    entry = plan->primary_entries + count * GPT_ENTRY;
    copy(entry, request->type_guid, 16);
    copy(entry + 16, request->unique_guid, 16);
    put64(entry + 32, plan->new_first);
    put64(entry + 40, plan->new_last);
    put64(entry + 48, 0);
    set_name(entry, request->name, name_length);
    finish(primary_header, backup_header, count + 1, plan);
    return GPT_OK;
}

enum gpt_error gpt_plan_rename(const unsigned char primary_header[GPT_SECTOR],
                               const unsigned char primary_entries[GPT_SECTOR],
                               const unsigned char backup_entries[GPT_SECTOR],
                               const unsigned char backup_header[GPT_SECTOR],
                               const char *from, const struct gpt_request *request, struct gpt_plan *plan)
{
    struct gpt_table table;
    unsigned name_length, found = 0, index = 0;
    enum gpt_error error = gpt_read(primary_header, primary_entries, backup_entries, backup_header, &table);
    if (error)
        return error;
    for (unsigned i = 0; i < table.entries; ++i) {
        if (name_is(&table.entry[i], request->name))
            return GPT_ALREADY_PRESENT;
        if (name_is(&table.entry[i], from)) {
            found = 1;
            index = i;
        }
    }
    if (!found)
        return GPT_NOT_FOUND;
    if (table.entries < 2 || !name_is(&table.entry[1], "Data") || index < 2)
        return GPT_UNEXPECTED_LAYOUT;
    if (!request_valid(request, gpt_chunk_sectors(primary_header), &name_length) ||
        table.entry[index].last + 1 - table.entry[index].first != request->sectors)
        return GPT_BAD_REQUEST;
    plan->data_first = table.entry[1].first;
    plan->data_last_before = plan->data_last_after = table.entry[1].last;
    plan->new_first = table.entry[index].first;
    plan->new_last = table.entry[index].last;
    copy(plan->primary_entries, primary_entries, GPT_SECTOR);
    copy(plan->primary_entries + index * GPT_ENTRY, request->type_guid, 16);
    set_name(plan->primary_entries + index * GPT_ENTRY, request->name, name_length);
    finish(primary_header, backup_header, table.entries, plan);
    return GPT_OK;
}

const char *gpt_error_text(enum gpt_error error)
{
    switch (error) {
    case GPT_OK: return "ok";
    case GPT_BAD_HEADER: return "the GPT headers are not valid or do not match each other";
    case GPT_BAD_ENTRIES: return "the GPT entry arrays are inconsistent";
    case GPT_UNEXPECTED_LAYOUT: return "the second partition is not Data, or the table is full";
    case GPT_ALREADY_PRESENT: return "a partition with that name already exists";
    case GPT_BAD_REQUEST: return "the requested partition is not valid for this disk";
    case GPT_NOT_FOUND: return "no partition has the name to rename";
    }
    return "unknown";
}
