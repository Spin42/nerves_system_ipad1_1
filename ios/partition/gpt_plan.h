/* SPDX-License-Identifier: GPL-2.0-only */
/* Plan the Nerves partition in the GPT that iOS's LwVM presents on
 * /dev/rdisk0s1: rename an existing partition, or carve a new one from the
 * end of the iOS Data partition, whatever other partitions the disk holds.
 * Pure computation on sector images; no I/O. Shared by the iOS tool, the
 * helper and the host tests. All multi-byte fields are little-endian, as on
 * disk. Nothing here divides: the A4 has no divide instruction and the iOS
 * programs link no division helper. */
#ifndef NERVES_GPT_PLAN_H
#define NERVES_GPT_PLAN_H

enum {
    GPT_SECTOR = 4096,
    GPT_ENTRY = 128,
};

/* iOS keeps the primary header and entry array in sectors 1 and 2. Where
 * the backup copies are depends on the size of the disk and is read from
 * the headers. */
#define GPT_PRIMARY_HEADER 1ULL
#define GPT_PRIMARY_ENTRIES 2ULL

/* The sector of the backup header, from the primary header of a disk of
 * disk_sectors sectors; 0 if the header is not a valid one for that disk. */
unsigned long long gpt_backup_header_sector(const unsigned char primary_header[GPT_SECTOR],
                                            unsigned long long disk_sectors);

/* The sector of the backup entry array, from the backup header; 0 if that
 * header is not valid. */
unsigned long long gpt_backup_entries_sector(const unsigned char backup_header[GPT_SECTOR]);

/* LwVM maps each partition in chunks of a power of two of bytes, set by the
 * size of the disk: 16 MiB on a 16 GB iPad. A partition that is not a whole
 * number of chunks cannot be published. The chunk in sectors, from the
 * primary header; 0 if the header is not valid. */
unsigned long long gpt_chunk_sectors(const unsigned char primary_header[GPT_SECTOR]);

/* The number, from 1, of the partition with this name, using the primary
 * copy alone; 0 if there is none or the table is not valid. iOS names the
 * partition's device with that number. */
unsigned gpt_find(const unsigned char primary_header[GPT_SECTOR], const unsigned char primary_entries[GPT_SECTOR],
                  const char *name);

struct gpt_entry_view {
    unsigned long long first, last; /* LBA, inclusive */
    char name[37];                  /* ASCII rendering of the UTF-16 name */
};

/* iOS keeps at most twelve partitions in its volume map. */
#define GPT_MAX_ENTRIES 12

struct gpt_table {
    unsigned entries;
    struct gpt_entry_view entry[GPT_MAX_ENTRIES];
};

enum gpt_error {
    GPT_OK = 0,
    GPT_BAD_HEADER,      /* signature, revision, size, CRC or self/alternate LBA */
    GPT_BAD_ENTRIES,     /* entry array CRC, count, order or copies differ */
    GPT_UNEXPECTED_LAYOUT, /* the second partition is not Data, or the table is full */
    GPT_ALREADY_PRESENT, /* a partition with the requested name exists */
    GPT_BAD_REQUEST,     /* size not a positive number of chunks, or too large */
    GPT_NOT_ALIGNED,     /* the Data partition is not a whole number of chunks */
    GPT_NOT_FOUND,       /* no partition has the name to rename */
};

/* Validate both headers and both entry arrays against each other and
 * describe the table. */
enum gpt_error gpt_read(const unsigned char primary_header[GPT_SECTOR],
                        const unsigned char primary_entries[GPT_SECTOR],
                        const unsigned char backup_entries[GPT_SECTOR],
                        const unsigned char backup_header[GPT_SECTOR],
                        struct gpt_table *table);

struct gpt_request {
    unsigned long long sectors;      /* size of the new partition */
    unsigned char type_guid[16];     /* on-disk byte order */
    unsigned char unique_guid[16];   /* on-disk byte order */
    const char *name;                /* ASCII, at most 36 characters */
};

struct gpt_plan {
    /* Data's range; unchanged by a rename. */
    unsigned long long data_first, data_last_before, data_last_after;
    unsigned long long new_first, new_last;
    /* Replacement images, in the order they must be written. */
    unsigned char backup_entries[GPT_SECTOR], backup_header[GPT_SECTOR];
    unsigned char primary_header[GPT_SECTOR], primary_entries[GPT_SECTOR];
};

/* Shrink the second partition, Data, by request->sectors and append one
 * entry for the released range. Every other entry is carried over unchanged,
 * however many there are. Inputs are left untouched. */
enum gpt_error gpt_plan_append(const unsigned char primary_header[GPT_SECTOR],
                               const unsigned char primary_entries[GPT_SECTOR],
                               const unsigned char backup_entries[GPT_SECTOR],
                               const unsigned char backup_header[GPT_SECTOR],
                               const struct gpt_request *request, struct gpt_plan *plan);

/* Give the partition named from, which must be request->sectors long, the
 * request's name and type; its unique GUID and range stay. Every other
 * entry is carried over unchanged. Inputs are left untouched. */
enum gpt_error gpt_plan_rename(const unsigned char primary_header[GPT_SECTOR],
                               const unsigned char primary_entries[GPT_SECTOR],
                               const unsigned char backup_entries[GPT_SECTOR],
                               const unsigned char backup_header[GPT_SECTOR],
                               const char *from, const struct gpt_request *request, struct gpt_plan *plan);

const char *gpt_error_text(enum gpt_error error);
#endif
