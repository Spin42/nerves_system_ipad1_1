// SPDX-License-Identifier: GPL-2.0-only
/*
 * k48yaftl -- iOS 5's own FTL (YAFTL) on the iPad 1's raw NAND (K48AP, Apple
 * A4), from Linux: what it holds, and writing into it the way iOS writes, so
 * that iOS's next mount adopts Linux's pages as its own.
 *
 * A port of Project Cascadia's k93yaftl.c (iPad 2 K93, raw NAND, iOS 6.1.3;
 * github.com/rzxvx/Project-Cascadia, pull request #45, GPL-2.0), whose
 * docs/research/k93-nand-write.md section 6 is the method: the stale marker
 * after iOS's saved context first (iOS's next mount then runs its full restore,
 * as after a crash), then whole superblocks closed by their BTOC, with a usn
 * above everything on the flash.  The program and erase path, and the armed
 * block it is limited to, are k48nandw.c's; VSVFL, the YAFTL map, LwVM, AES
 * and whitening are k48nand.c's.
 *
 * What the iPad 1 and iOS 5.1.1 change (measured on the device, read-only):
 *  - 4 KiB pages: the BTOC takes NBTOC = 2 pages, so a superblock has 2046
 *    user pages (offsets 0..2045) and its BTOC at 2046 and 2047: 2046 u32
 *    LPNs then FFFFFFFF, entries 0..1023 in the first page, each page under
 *    the META key with its own row's IV (k48nand.c read_btoc);
 *  - context slots of 17 pages: a set of 16 pages (ctx_set_pages(), the
 *    geometry formula; the CX01 header's +0x2c reads 10 here and is not the
 *    set's length) and the marker page with usn W + 1;
 *  - the marker is a copy of the set's page 3 (iOS 6: page 2);
 *  - LPNs are 4 KiB: the LwVM rules that depend on the disk's block size take
 *    it (partitions from 0x6000, 4 KiB aligned), the backup copy of the table
 *    is LPN 4095, the last page of chunk 0.
 * The rules taken from iOS 6.1.3 and not yet confirmed on iOS 5.1.1 are
 * marked UNVERIFIED (iOS 5) where they are used.
 *
 *   k48yaftl selftest            no hardware: the write tool's selftest, the
 *                                context and disk geometry, the BTOC encoding,
 *                                the LwVM check against an iPad 1 table
 *   k48yaftl lwvm-check FILE [BLOCK]
 *                                no hardware: a table file against the check
 *   k48yaftl ctl                 read only: the newest context set, its slots,
 *                                and whether iOS's marker follows it
 *   k48yaftl inspect [SB...]     read only: control superblocks, the newest
 *                                user superblocks (metadata, BTOC), and SB...
 *   k48yaftl pages SB [FROM [N [BYTES]]]
 *                                read only: SB's pages, metadata and the first
 *                                BYTES bytes decrypted
 *   k48yaftl write-test START SEED [--dry] [--sb N]
 *                                WRITES the marker (if missing), then one free
 *                                superblock: LPNs START..START+2045 with a
 *                                pattern from SEED and its BTOC; only LPNs in
 *                                chunks LwVM marks free
 *   k48yaftl check START SEED    read only: those LPNs through the reader's map
 *   k48yaftl write-lpns START FILE [--expect OLD] [--dry]
 *                                WRITES FILE's 4 KiB pages to LPNs START.. (the
 *                                marker first if needed); never into Data;
 *                                chunk 0 (LwVM's) only with --expect: LPN
 *                                START must read as OLD's first page now
 *   k48yaftl lwvm-apply NEW OLD [--dry]
 *                                WRITES the LwVM table NEW to LPN 0 and its
 *                                backup LPN 4095, only if both hold OLD (or
 *                                NEW) now and NEW passes the check
 *   k48yaftl serve [--carry] PART[:rw|:ro] ...
 *                                /dev/nbd0.. for the named LwVM partitions
 *                                (System, Data, Linux, Nerves), read-only, or
 *                                for Linux and Nerves read-write: WRITES through
 *                                the engine and its GC until SIGTERM / SIGINT
 *
 * Safety, structurally:
 *  - every program and erase goes through k48nandw.c's arm(): a block is
 *    armable only after this process found its superblock free (every bank's
 *    first page erased, then every page of it erased), not a control
 *    superblock, no physical block below 20 (VSVFL contexts) -- or, for the
 *    marker, the erased page right after the newest context set -- or, for
 *    the GC, a closed user superblock none of whose pages the map still
 *    points at, every current one copied and read back first;
 *  - the marker before any other program or erase; nothing at all when the
 *    context does not look exactly as known (ctl_find);
 *  - whole superblocks, user pages in offset order, every page read back;
 *    one open at a time; the usn above every usn on the flash;
 *  - the last KEEP_FREE free superblocks are never taken, and a new data
 *    write leaves the GC two more (GC_FLOOR);
 *  - every LPN of new data is checked against the LwVM chunks this command
 *    allows (yw_put_enc): never Data; only the GC copies other LPNs, byte for
 *    byte;
 *  - nothing is written when iOS's own newest user and BTOC pages carry other
 *    metadata than this tool writes (model_check).
 *
 * Left out (k93yaftl has it): k93lv's Linux volume in the VSVFL pool.
 *
 * Build: tools/nand/build (tools/nand/out/k48yaftl).  Host tests:
 * test/test_k48yaftl.c (the BTOC through the reader's code) and
 * test/k48yaftl_sim.c (the engine and its GC on a model flash, iOS's
 * restore at random power cuts) and test/k48serve_test.c (the NBD requests of
 * serve against a model of the disk).
 */
#define K48NANDW_LIB
#include "k48nandw.c"

#if !defined(K48YAFTL_SIM) || defined(K48YAFTL_SIM_SERVE)
#include <arpa/inet.h>
#include <endian.h>
#include <linux/nbd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#endif
#ifndef K48YAFTL_SIM
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/reboot.h>
#endif

#define T_CTX           0x20
#define NUSER           (PPSB - NBTOC)
#define MAX_BTOC        4
/* Free superblocks never taken.  iOS 5's YAFTL itself runs with few: before a write it
 * collects garbage while numAvailable (free minus its index reserve, numIAvailableBlocks)
 * <= the blocks needed + 5, and its context reads numAvailable 7, index reserve 2.  The
 * count here leaves out the erased superblocks of every VSVFL control list, which iOS
 * counts as free (3 on this unit), so keeping 4 leaves iOS at least 7 free, numAvailable
 * >= 5: it collects a superblock or two at its next write, as it does in normal use. */
#define KEEP_FREE       4
/* A new data write never takes a superblock that leaves GC_FLOOR or fewer free: the two
 * above KEEP_FREE are the GC's room for its copies (see the GC). */
#define GC_FLOOR        (KEEP_FREE + 2)

/* ---- geometry ------------------------------------------------------------------------ */

static uint32_t ceil_div(uint64_t a, uint32_t b)
{
    return (uint32_t)((a + b - 1) / b);
}

/* Pages of one context set: iphone-dataprotection yaftl.py's ctrlBlockPageOffset
 * (TOC page indices, block statuses, read counts, erase counts, valid-page
 * counts for data and index, two copies of a BTOC, two more).  16 for the iPad 1
 * (4 KiB pages, 2048 per superblock, 1952 superblocks), 10 for the K93 (8 KiB):
 * both measured.  A slot is the set and its marker page. */
static unsigned ctx_set_pages(unsigned ppsb, unsigned page, unsigned nsb)
{
    unsigned toc = ceil_div(4ull * ppsb, page);
    unsigned arr = ceil_div(4ull * ppsb * nsb, page);
    unsigned idx = ceil_div(4ull * arr, page), st = ceil_div(nsb, page);
    unsigned rc = ceil_div(2ull * nsb, page), ec = ceil_div(4ull * nsb, page);
    return idx + st + rc + ec + 2 * rc + 2 * toc + 2;
}

/* The block device YAFTL publishes, in LPNs (k93-nand.md 8, YAFTL_Open): user
 * LPNs of all but 8 superblocks, less 3 superblocks of index pages per
 * (entries per page) superblocks' worth, rounded down to 99/100.  3933468 for
 * the K93 (k93yaftl's constant).  UNVERIFIED (iOS 5): the iPad 1's value is
 * compared with LwVM's media size, and the smaller one bounds every write. */
static uint32_t disk_lpns(unsigned nsb, unsigned nuser, unsigned page, unsigned ppsb)
{
    uint64_t total = (uint64_t)(nsb - 8) * nuser;
    uint64_t idx = 3ull * ceil_div(total, nuser * (page / 4));
    uint64_t lpns = total - (uint64_t)ppsb * idx;
    return (uint32_t)(99 * ((lpns - 1) / 100));
}

/* The page of the context set the marker copies: 3 on iOS 5.1.1 (measured on
 * this iPad: control superblock 4, set at 17..32, the marker at 33 equals page
 * 20 decrypted and no other); 2 on iOS 6.1.3. */
static unsigned marker_source(void)
{
    return 3;
}

static unsigned CTXN;           /* context set pages; a slot is CTXN + 1 */
static uint32_t lpn_limit;      /* LPNs past it are never written */
static uint8_t wchunk[1024];    /* the LwVM chunks the running command may write */
static unsigned wchunk_bits = 24;

static int lpn_ok(uint32_t lpn)
{
    uint64_t c = (uint64_t)lpn * G.c->page >> wchunk_bits;
    return lpn < lpn_limit && c < 1024 && wchunk[c];
}

/* ---- output ---------------------------------------------------------------------------- */

static void hexline(const char *tag, const uint8_t *p, unsigned n)
{
    printf("%s", tag);
    for (unsigned i = 0; i < n; i++)
        printf("%s%02x", i && !(i % 4) ? " " : "", p[i]);
    printf("  |");
    for (unsigned i = 0; i < n; i++)
        putchar(p[i] >= 32 && p[i] < 127 ? p[i] : '.');
    printf("|\n");
}

static void meta_line(uint32_t vpn, int st, const uint8_t *m)
{
    if (st == 2)
        printf("    vpn %8u  erased\n", vpn);
    else if (st < 1)
        printf("    vpn %8u  unreadable (%d)\n", vpn, st);
    else
        printf("    vpn %8u  lpn %08x  usn %08x  b8 %02x  type %02x\n", vpn, le32(m), le32(m + 4), m[8], m[9]);
}

/* ---- encryption: k48nandw.c's table AES, with either key ------------------------------ */

static uint32_t EK_USER[44];

static void aese_cbc(const uint32_t *ek, uint32_t seed, const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t iv[16], b[16];
    iv_for(seed, iv);
    for (size_t o = 0; o + 16 <= len; o += 16) {
        for (int i = 0; i < 16; i++)
            b[i] = in[o + i] ^ iv[i];
        aese_block(ek, b, out + o);
        memcpy(iv, out + o, 16);
    }
}

static void enc_init(void)
{
    uint8_t rk[176];
    aes_expand(KEY_META, RK_META);
    aese_init();
    aes_expand(KEY_USER, rk);
    for (int i = 0; i < 44; i++)
        EK_USER[i] = GETU32(rk + 4 * i);
}

/* ---- what the tool writes: metadata (12 bytes, 10 stored) ---------------------------- */

static void put_meta(uint8_t meta[12], uint32_t lpn, uint32_t usn, uint8_t b8, uint8_t type)
{
    memset(meta, 0xff, 12);
    memcpy(meta, &lpn, 4);
    memcpy(meta + 4, &usn, 4);
    meta[8] = b8;
    meta[9] = type;
}

/* user page: {LPN, usn, 0, 0x10}; model_check compares it with iOS's newest */
static void user_meta(uint8_t meta[12], uint32_t lpn, uint32_t usn)
{
    put_meta(meta, lpn, usn, 0, T_USER);
}

/* BTOC page: iOS 5.1.1 writes {0, page 0's usn - 1, 0, 0x08} on the superblocks it fills
 * in normal use (measured on three), and {0, 0, 0, 0x08}, the form iOS 6 always writes, on
 * the one that was open before a clean restart (measured on two).  This tool writes the
 * first. */
static void btoc_meta(uint8_t meta[12], uint32_t first_usn)
{
    put_meta(meta, 0, first_usn - 1, 0, T_BTOC);
}

/* M is iOS's BTOC page metadata in one of the two forms above, for a superblock whose
 * page 0 carries FIRST_USN */
static int btoc_meta_known(const uint8_t m[META_BYTES], uint32_t first_usn)
{
    uint8_t want[12];
    btoc_meta(want, first_usn);
    if (!memcmp(m, want, META_BYTES))
        return 1;
    put_meta(want, 0, 0, 0, T_BTOC);
    return !memcmp(m, want, META_BYTES);
}

/* marker: {0, W + 1, 0, 0x20}, as iOS's own markers on this iPad (pages 16 and
 * 33 of control superblock 4) */
static void marker_meta(uint8_t meta[12], uint32_t W)
{
    put_meta(meta, 0, W + 1, 0, T_CTX);
}

/* The BTOC's plaintext, NBTOC pages: one u32 LPN per user page, then FF; entry
 * k in page k / (page / 4) -- the reader concatenates the pages in this order */
static void btoc_encode(const uint32_t *lpns, unsigned n, uint8_t *plain)
{
    memset(plain, 0xff, (size_t)NBTOC * G.c->page);
    for (unsigned i = 0; i < n; i++) {
        uint32_t l = lpns[i];
        memcpy(plain + 4 * i, &l, 4);
    }
}

/* ---- where a vpn lives ------------------------------------------------------------------ */

/* vpn -> virtual CE, physical block, row (vpn_loc's arithmetic, the block kept) */
static void vpn_where(uint32_t vpn, int *vce, uint32_t *pblk, uint32_t *row, int *remapped)
{
    uint32_t vblock = vpn / PPSB, off = vpn % PPSB;
    uint32_t vbank = off % TB, vpage = off / TB;
    *vce = vbank % NCE;
    uint32_t b0 = conv(vbank / NCE, vblock);
    *pblk = remap(*vce, b0);
    *remapped = *pblk != b0;
    *row = row_of(&G, *pblk, vpage);
}

static int is_ctrl(uint32_t sb)
{
    for (unsigned c = 0; c < NCE; c++)
        for (int i = 0; i < 3; i++)
            if (V[c].ctrl[i] == sb)
                return 1;
    return 0;
}

/* ---- the flash under the write engine: the iPad's -- or, in K48YAFTL_SIM (the host
 * tests), a model of it that iOS's restore and the reader are checked against ---------- */

#ifdef K48YAFTL_SIM
static int yv_read(uint32_t vpn, uint8_t *raw, uint8_t m[META_BYTES], uint32_t *rowp);
static uint32_t yv_row(uint32_t vpn);
static int yv_prog(uint32_t vpn, const uint8_t *enc, const uint8_t meta[12]);
static int yv_erase(uint32_t sb);
static int yv_free_ok(uint32_t sb);
static int yv_free_full(uint32_t sb);
static void yv_allow(uint32_t vpn);
#else
static int yv_read(uint32_t vpn, uint8_t *raw, uint8_t m[META_BYTES], uint32_t *rowp)
{
    return read_vpn(vpn, raw, m, rowp);
}

static uint32_t yv_row(uint32_t vpn)
{
    int vce, rem;
    uint32_t pblk, row;
    vpn_where(vpn, &vce, &pblk, &row, &rem);
    return row;
}

static int yv_prog(uint32_t vpn, const uint8_t *enc, const uint8_t meta[12])
{
    int vce, rem;
    uint32_t pblk, row;
    uint8_t mw[META_BYTES], nst = 0;
    vpn_where(vpn, &vce, &pblk, &row, &rem);
    meta_unwhiten(meta, mw, row);
    arm(OP_PROGRAM, vce, pblk);
    int r = program_page(vce_bus[vce], vce_ce[vce], row, enc, mw, &nst, META_PRE, 1, 0);
    disarm();
    if (r)
        fprintf(stderr, "k48yaftl: program of vpn %u (vCE %d block %u row 0x%x) failed: %d, status 0x%02x\n", vpn,
                vce, pblk, row, r, nst);
    return r;
}

/* the marker's block: cleared by ctl_find's checks of the page (yw_mark) */
static void yv_allow(uint32_t vpn)
{
    int vce, rem;
    uint32_t pblk, row;
    vpn_where(vpn, &vce, &pblk, &row, &rem);
    allow_block(vce, pblk);
}

/* a free superblock Linux may take: every bank's first page erased, not a control
 * superblock, no physical block below 20 (VSVFL contexts) */
static int sb_free_ok(uint32_t sb, int verbose)
{
    uint8_t m[META_BYTES];
    if (sb < 1 || sb >= NSB || is_ctrl(sb))
        return 0;
    for (uint32_t b = 0; b < TB; b++) {
        int vce, rem;
        uint32_t pblk, row;
        vpn_where(sb * PPSB + b, &vce, &pblk, &row, &rem);
        if (pblk < 20 || pblk >= G.c->blocks)
            return 0;
        if (read_phys(vce, row, pdata, m) != 2)
            return 0;
        if (verbose)
            printf("    bank %u: vCE %d block %u%s\n", b, vce, pblk, rem ? " (replacement)" : "");
    }
    return 1;
}

static int yv_free_ok(uint32_t sb)
{
    return sb_free_ok(sb, 0);
}

/* every page of every bank erased: what iOS counts as free may hold programmed
 * pages after an erased first one, and those are left alone */
static int yv_free_full(uint32_t sb)
{
    uint8_t m[META_BYTES];
    for (uint32_t off = 0; off < PPSB; off++) {
        int st = read_vpn(sb * PPSB + off, pdata, m, NULL);
        if (st != 2) {
            printf("superblock %u: page %u is not erased (status %d): not taken\n", sb, off, st);
            return 0;
        }
    }
    return 1;
}

/* every bank's block of SB erased, its first and last page reading erased after it; never
 * a control superblock, nothing when a bank's block is below 20 (VSVFL contexts) */
static int yv_erase(uint32_t sb)
{
    uint8_t m[META_BYTES];
    if (sb < 1 || sb >= NSB || is_ctrl(sb))
        return fprintf(stderr, "k48yaftl: REFUSING to erase superblock %u\n", sb), -1;
    for (uint32_t b = 0; b < TB; b++) {
        int vce, rem;
        uint32_t pblk, r0;
        vpn_where(sb * PPSB + b, &vce, &pblk, &r0, &rem);
        if (pblk < 20 || pblk >= G.c->blocks)
            return fprintf(stderr, "k48yaftl: REFUSING to erase superblock %u: bank %u is block %u\n", sb, b, pblk),
                   -1;
    }
    for (uint32_t b = 0; b < TB; b++) {
        int vce, rem;
        uint32_t pblk, r0;
        uint8_t nst = 0;
        vpn_where(sb * PPSB + b, &vce, &pblk, &r0, &rem);
        allow_block(vce, pblk);
        arm(OP_ERASE, vce, pblk);
        int r = erase_block(vce_bus[vce], vce_ce[vce], pblk, &nst);
        disarm();
        if (r || read_phys(vce, r0, pdata, m) != 2 || read_phys(vce, row_of(&G, pblk, G.c->ppb - 1), pdata, m) != 2)
            return fprintf(stderr, "k48yaftl: erase of vCE %d block %u failed (%d, status 0x%02x)\n", vce, pblk, r,
                           nst), -1;
    }
    return 0;
}
#endif

static uint8_t ybuf[MAX_PAGE] __attribute__((aligned(8)));

static int verify_vpn(uint32_t vpn, const uint8_t *plain, const uint8_t meta[12], const uint32_t *dk, uint32_t seed)
{
    static uint8_t raw[MAX_PAGE] __attribute__((aligned(8))), dec[MAX_PAGE];
    uint8_t m[META_BYTES];
    uint32_t row;
    int st = yv_read(vpn, raw, m, &row);
    if (st != 1)
        return fprintf(stderr, "k48yaftl: vpn %u reads back with status %d\n", vpn, st), -1;
    if (memcmp(m, meta, META_BYTES))
        return fprintf(stderr, "k48yaftl: vpn %u metadata reads back differently\n", vpn), -1;
    aesf_cbc(dk, dk == DK_META ? row : seed, raw, dec, G.c->page);
    if (memcmp(dec, plain, G.c->page))
        return fprintf(stderr, "k48yaftl: vpn %u data reads back differently\n", vpn), -1;
    return 0;
}

/* a page as it was programmed, byte for byte (the GC's raw copies) */
static int verify_raw(uint32_t vpn, const uint8_t *raw, const uint8_t meta[12])
{
    static uint8_t got[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t m[META_BYTES];
    int st = yv_read(vpn, got, m, NULL);
    if (st != 1)
        return fprintf(stderr, "k48yaftl: vpn %u reads back with status %d\n", vpn, st), -1;
    if (memcmp(m, meta, META_BYTES) || memcmp(got, raw, G.c->page))
        return fprintf(stderr, "k48yaftl: vpn %u reads back differently\n", vpn), -1;
    return 0;
}

/* ---- the control state ------------------------------------------------------------------
 * iOS's mount (k93-nand-write.md 6, iphone-dataprotection's YAFTL open): the control
 * superblock whose page 0 has the highest usn, slots of CTXN + 1 pages from page 0,
 * the first slot whose last page (the marker) reads erased is quick-mounted.
 * Before its first program after a mount, iOS programs that marker: a copy of the
 * set's page marker_source(), usn W + 1.  So a set followed by nothing is trusted,
 * one followed by its marker makes the next mount a full restore. */

struct ctl {
    uint32_t sb, set_off, W, next, hdr_n;
    unsigned markers;           /* iOS's own markers found to follow the rule */
    int marked;
    int changed;                /* what iOS changed after the set (ctx_after); -1 not known */
};

/* the decrypted page OFF of control superblock SB; its status */
static int ctx_plain(uint32_t sb, uint32_t off, uint8_t *out, uint8_t m[META_BYTES])
{
    uint32_t row;
    int st = yv_read(sb * PPSB + off, ybuf, m, &row);
    if (st == 1)
        aesf_cbc(DK_META, row, ybuf, out, G.c->page);
    return st;
}

/* the slot at SLOT of SB: its header's W (0 when it has no CX01 header) */
static uint32_t slot_W(uint32_t sb, uint32_t slot)
{
    static uint8_t dec[MAX_PAGE];
    uint8_t m[META_BYTES];
    if (ctx_plain(sb, slot, dec, m) != 1 || m[9] != T_CTX || memcmp(dec, "CX01", 4) || le32(m + 4) != le32(dec + 0x10))
        return 0;
    return le32(dec + 0x10);
}

/* 1: the marker of the slot at SLOT is programmed exactly as iOS programs one */
static int marker_ok(uint32_t sb, uint32_t slot, uint32_t W)
{
    static uint8_t a[MAX_PAGE], b[MAX_PAGE];
    uint8_t m[META_BYTES], mm[12];
    if (ctx_plain(sb, slot + CTXN, a, m) != 1)
        return 0;
    marker_meta(mm, W);
    if (memcmp(m, mm, META_BYTES))
        return 0;
    if (ctx_plain(sb, slot + marker_source(), b, m) != 1)
        return 0;
    return !memcmp(a, b, G.c->page);
}

static int lv_chunk(uint32_t lpn, const char **name);

/* What iOS changed after its newest set, which its marker records: the pages of the
 * set's open user and index blocks past the counts the set holds (header +0x0c/+0x66,
 * +0x14/+0x68), with the first few LPNs and their partitions, the user superblocks opened
 * since (page 0 newer than W), and the blocks erased though in use in the set (control
 * superblocks aside: the slots manage them).  Their
 * number, or -1 when it cannot be told (no superblock survey). */
static int ctx_after(const struct ctl *C, int verbose)
{
    static uint8_t hdr[MAX_PAGE];
    uint8_t m[META_BYTES];
    int changes = 0;
    if (ctx_plain(C->sb, C->set_off, hdr, m) != 1)
        return -1;
    uint32_t blk[2] = { le32(hdr + 0x0c), le32(hdr + 0x14) };
    unsigned used[2] = { (unsigned)(hdr[0x66] | hdr[0x67] << 8), (unsigned)(hdr[0x68] | hdr[0x69] << 8) };
    for (int k = 0; k < 2; k++) {
        unsigned n = 0;
        if (blk[k] >= NSB || used[k] > NUSER)
            return -1;
        if (verbose)
            printf("  after the set, %s block %u (%u pages in the set):", k ? "index" : "user", blk[k], used[k]);
        for (uint32_t off = used[k]; off < NUSER && yv_read(blk[k] * PPSB + off, ybuf, m, NULL) == 1; off++, n++)
            if (n < 8 && verbose) {
                const char *name = "";
                if (!k)
                    lv_chunk(le32(m), &name);
                printf(" %s%x%s%s", k ? "toc " : "lpn ", le32(m), *name ? " " : "", name);
            }
        if (verbose)
            printf("%s %u page(s)\n", n > 8 ? " ..." : "", n);
        changes += (int)n;
    }
    unsigned newer = 0;
    if (!sbinfo)
        return -1;
    for (uint32_t sb = 0; sb < NSB; sb++)
        newer += sbinfo[sb].st == 1 && IS_USER(sbinfo[sb].type) && sbinfo[sb].usn > C->W;
    if (verbose)
        printf("  user superblocks opened after the set: %u\n", newer);
    changes += (int)newer;
    /* the set's block statuses (page 10) against the flash: erased since, though not FREE */
    static uint8_t st10[MAX_PAGE];
    unsigned erased = 0, shown = 0;
    if (ctx_plain(C->sb, C->set_off + 10, st10, m) != 1)
        return -1;
    if (verbose)
        printf("  erased since the set, though not FREE in it:");
    for (uint32_t sb = 0; sb < NSB && sb < G.c->page; sb++)
        if (st10[sb] != 0xff && !is_ctrl(sb) && sbinfo[sb].st == 2) {   /* the survey's page 0 */
            erased++;
            if (shown++ < 8 && verbose)
                printf(" %u (status %02x)", sb, st10[sb]);
        }
    if (verbose)
        printf("%s %u block(s)\n", erased > 8 ? " ..." : "", erased);
    return changes + (int)erased;
}

static int ctl_find(struct ctl *C, int verbose)
{
    static uint8_t dec[MAX_PAGE];
    uint8_t m[META_BYTES];
    memset(C, 0, sizeof(*C));
    C->sb = NONE;
    for (unsigned c = 0; c < NCE; c++)
        for (int i = 0; i < 3; i++) {
            uint32_t sb = V[c].ctrl[i], seen = 0;
            for (unsigned c2 = 0; c2 < c * 3 + i; c2++)
                seen |= V[c2 / 3].ctrl[c2 % 3] == sb;
            if (sb >= NSB || seen)
                continue;
            /* sets begin only at slot starts: those are read, then the pages of the last
             * slot up to the first erased one */
            uint32_t next = PPSB, s = 0;
            for (; s < PPSB; s += CTXN + 1) {
                int st = ctx_plain(sb, s, dec, m);
                if (st == 2)
                    break;
                if (st != 1 || m[9] != T_CTX || memcmp(dec, "CX01", 4))
                    continue;
                uint32_t W = le32(dec + 0x10);
                if (le32(m + 4) == W && (C->sb == NONE || W > C->W)) {
                    C->sb = sb;
                    C->set_off = s;
                    C->hdr_n = le32(dec + 0x2c);
                    C->W = W;
                }
            }
            for (uint32_t off = s ? s - CTXN : 0; off < PPSB && off <= s; off++)
                if (yv_read(sb * PPSB + off, ybuf, m, NULL) == 2) {
                    next = off;
                    break;
                }
            if (C->sb == sb)
                C->next = next;
            if (verbose)
                printf("  control superblock %u: %u pages written\n", sb, next);
        }
    if (C->sb == NONE)
        return fprintf(stderr, "k48yaftl: no context set (CX01) in any control superblock\n"), -1;
    if (C->set_off % (CTXN + 1))
        return fprintf(stderr, "k48yaftl: the newest set is at page %u: not on a slot of %u pages\n", C->set_off,
                       CTXN + 1), -1;
    for (uint32_t k = 0; k < CTXN; k++) {
        int st = yv_read(C->sb * PPSB + C->set_off + k, ybuf, m, NULL);
        if (st != 1 || m[9] != T_CTX || le32(m + 4) != C->W)
            return fprintf(stderr, "k48yaftl: the newest set (superblock %u from page %u, %u pages) is not whole at "
                           "page %u\n", C->sb, C->set_off, CTXN, C->set_off + k), -1;
    }
    /* every earlier slot: a set and its marker as iOS programs one, so the slot scan
     * passes it -- and each is a check of marker_source() on iOS's own pages */
    for (uint32_t s = 0; s < C->set_off; s += CTXN + 1) {
        uint32_t W = slot_W(C->sb, s);
        if (!W || !marker_ok(C->sb, s, W))
            return fprintf(stderr, "k48yaftl: the older slot at page %u has no set and marker as known (marker "
                           "= set page %u, usn W + 1)\n", s, marker_source()), -1;
        C->markers++;
    }
    /* which control superblock each CE's list selects: the highest page-0 usn, erased ignored.
     * YAFTL takes the list of the most updated VSVFL context -- the highest usn_inc, the later
     * CE on a tie (openiBoot vsvfl.c get_most_updated_context, iphone-dataprotection
     * VFL_get_FTLCtrlBlock); the other CEs' lists are older copies and only shown. */
    unsigned auth = 0;
    for (unsigned c = 0; c < NCE; c++)
        if (V[c].usn_inc >= V[auth].usn_inc)
            auth = c;
    if (verbose)
        printf("  the most updated VSVFL context is vCE %u's (usn_inc 0x%x): its list is YAFTL's\n", auth,
               V[auth].usn_inc);
    for (unsigned c = 0; c < NCE; c++) {
        uint32_t best = NONE, bu = 0;
        for (int i = 0; i < 3; i++) {
            uint32_t sb = V[c].ctrl[i];
            if (sb < NSB && yv_read(sb * PPSB, ybuf, m, NULL) == 1 && le32(m + 4) != NONE &&
                (best == NONE || le32(m + 4) > bu))
                best = sb, bu = le32(m + 4);
        }
        if (verbose)
            printf("  vCE %u's list %u %u %u selects superblock %d\n", c, V[c].ctrl[0], V[c].ctrl[1], V[c].ctrl[2],
                   best == NONE ? -1 : (int)best);
        if (c == auth && best != C->sb)
            return fprintf(stderr, "k48yaftl: vCE %u's list (YAFTL's) selects superblock %d, not %u with the newest "
                           "set\n", c, best == NONE ? -1 : (int)best, C->sb), -1;
    }
    uint32_t after = C->set_off + CTXN;
    if (after < C->next) {
        if (!marker_ok(C->sb, C->set_off, C->W) || C->next != after + 1)
            return fprintf(stderr, "k48yaftl: what follows the newest set (pages %u..%u) is not iOS's marker\n",
                           after, C->next - 1), -1;
        C->marked = 1;
        C->markers++;
    } else if (after != C->next) {
        return fprintf(stderr, "k48yaftl: the control superblock's next page %u is not right after the set (%u)\n",
                       C->next, after), -1;
    } else if (after >= PPSB) {
        return fprintf(stderr, "k48yaftl: no room for the marker after the set\n"), -1;
    }
    C->changed = C->marked ? ctx_after(C, verbose) : 0;
    if (verbose)
        printf("context: superblock %u, set at %u (%u pages, header +0x2c %u), W %08x; %s; next free page %u; %u "
               "marker(s) of iOS's match set page %u\n", C->sb, C->set_off, CTXN, C->hdr_n, C->W,
               C->marked ? "ALREADY followed by the marker (iOS will restore)"
                         : "nothing after it (iOS would quick-mount it)", C->next, C->markers, marker_source());
    return 0;
}

#include "k48ctx.c"
#include "k48carry.c"

/* ---- checks against iOS's own pages (hardware) ---------------------------------------- */

/* decrypt + re-encrypt == what is on the flash: a user page, and a META page */
static int enc_check(uint32_t user_vpn, uint32_t meta_vpn)
{
    static uint8_t raw[MAX_PAGE] __attribute__((aligned(8))), dec[MAX_PAGE], enc[MAX_PAGE];
    uint8_t m[META_BYTES];
    uint32_t row;
    int bad = 0;
    if (yv_read(user_vpn, raw, m, &row) != 1 || !IS_USER(m[9]))
        return fprintf(stderr, "k48yaftl: vpn %u is not a readable user page\n", user_vpn), -1;
    aesf_cbc(DK_USER, le32(m), raw, dec, G.c->page);
    aese_cbc(EK_USER, le32(m), dec, enc, G.c->page);
    bad |= memcmp(enc, raw, G.c->page) != 0;
    if (yv_read(meta_vpn, raw, m, &row) != 1)
        return fprintf(stderr, "k48yaftl: vpn %u unreadable\n", meta_vpn), -1;
    aesf_cbc(DK_META, row, raw, dec, G.c->page);
    aese_cbc(EK_META, row, dec, enc, G.c->page);
    bad |= (memcmp(enc, raw, G.c->page) != 0) << 1;
    printf("encoder check: user page vpn %u %s, META page vpn %u %s\n", user_vpn, bad & 1 ? "DIFFERS" : "identical",
           meta_vpn, bad & 2 ? "DIFFERS" : "identical");
    return bad ? -1 : 0;
}

/* ---- the write engine --------------------------------------------------------------------
 * yw_init: context, usn base, free count.  yw_open: the marker first (once), then a
 * free superblock, its blocks erased.  yw_put: the next page of it, read back.
 * yw_close: the BTOC when the superblock is full; a partial one stays open (iOS's
 * restore takes the newest one up to its first hole, then copies it out). */

struct yw {
    struct ctl C;
    uint32_t base;                      /* next usn */
    uint32_t usn, sb, off;              /* the open superblock */
    uint32_t toc[MAX_BTOC * MAX_PAGE / 4];
    int marked, open, verbose, dry, verify;
    int carried;                        /* the open superblock is iOS's, continued (carry mode) */
    int gc, in_gc;                      /* the GC set up (gc_setup); copying now */
    uint32_t nfree, last_sb, newest[4]; /* the newest data superblocks, newest first */
    uint64_t pages, sbs, failed;
};

static uint32_t yw_keep = KEEP_FREE, gc_floor = GC_FLOOR;

/* the GC's view of each superblock (gc_setup): candidates are SB_CLOSED, with sbvalid
 * their pages the map points at */
enum { SB_NOT = 0, SB_CLOSED = 1, SB_OPEN = 2, SB_GIVEN_UP = 3 };
static uint8_t *sbstate;
static uint16_t *sbvalid;
static struct { uint64_t runs, victims, moved, failed; } gst;
static volatile sig_atomic_t ystop;     /* serve: SIGTERM / SIGINT seen */

static void yw_gc(struct yw *y);

static void l2v_set(uint32_t lpn, uint32_t vpn)
{
    l2v_get(lpn);                       /* a block from iOS's index is filled first */
    take(lpn, vpn);                     /* makes the map block */
    if (l2v[lpn >> MB_SHIFT])
        l2v[lpn >> MB_SHIFT][lpn & (MB_LPNS - 1)] = vpn;
}

static int yw_init(struct yw *y, int verbose)
{
    uint8_t m[META_BYTES];
    uint32_t nu[4] = { 0 }, newest_i = NONE, ni = 0;
    memset(y, 0, sizeof(*y));
    y->verbose = verbose;
    y->verify = 1;
    y->sb = NONE;
    y->last_sb = NSB;
    for (int k = 0; k < 4; k++)
        y->newest[k] = NONE;
    if (ctl_find(&y->C, verbose))
        return -1;
    y->marked = y->C.marked;
    /* the usn: above every first readable page's, every page of the newest data and index
     * superblocks, and the marker (W + 1); then a margin */
    uint32_t maxu = y->C.W + 1;
    for (uint32_t s = 0; s < NSB; s++) {
        int st = -1;
        uint32_t u = NONE;
        uint8_t type = 0;
        if (sbinfo && sbinfo[s].st)             /* the same first page as the loop below finds */
            st = sbinfo[s].st, u = sbinfo[s].usn, type = sbinfo[s].type;
        else {
            for (uint32_t off = 0; off < NUSER && st < 1; off++)
                if ((st = yv_read(s * PPSB + off, ybuf, m, NULL)) == 2 && off == 0)
                    break;
            if (st == 1)
                u = le32(m + 4), type = m[9];
        }
        if (st == 2) {
            y->nfree += !is_ctrl(s);
            continue;
        }
        if (st != 1)
            continue;
        if (u != NONE && u > maxu && !is_ctrl(s))
            maxu = u;
        if (IS_USER(type) && !is_ctrl(s))
            for (int k = 0; k < 4; k++)
                if (y->newest[k] == NONE || u > nu[k]) {
                    for (int j = 3; j > k; j--)
                        y->newest[j] = y->newest[j - 1], nu[j] = nu[j - 1];
                    y->newest[k] = s, nu[k] = u;
                    break;
                }
        if ((type & T_INDEX) && (newest_i == NONE || u > ni))
            newest_i = s, ni = u;
    }
    for (int k = 0; k < 2 && map_ctx_W != y->C.W; k++) {   /* carry_map checked them */
        uint32_t s = k ? newest_i : y->newest[0], off = 0;
        if (s != NONE && sbinfo && sbinfo[s].scanned) {    /* its user pages' usns already read */
            if (sbinfo[s].pmax != NONE && sbinfo[s].pmax > maxu)
                maxu = sbinfo[s].pmax;
            off = NUSER;
        }
        for (; s != NONE && off < PPSB; off++)
            if (yv_read(s * PPSB + off, ybuf, m, NULL) == 1 && le32(m + 4) != NONE && le32(m + 4) > maxu)
                maxu = le32(m + 4);
    }
    y->base = maxu + 16;
    if (verbose)
        printf("usn: newest context %08x, highest elsewhere %08x (newest data superblock %d, index %d) -> from "
               "%08x; %u free superblocks (%u are never taken)\n", y->C.W, maxu,
               y->newest[0] == NONE ? -1 : (int)y->newest[0], newest_i == NONE ? -1 : (int)newest_i, y->base,
               y->nfree, yw_keep);
    return 0;
}

/* iOS's own newest pages carry the metadata this tool writes: user {LPN, usn, 0, 0x10},
 * BTOC type 0x08 with b8 0 (its LPN and usn fields printed: UNVERIFIED (iOS 5)) */
static int model_check(const struct yw *y)
{
    uint8_t m[META_BYTES], want[12];
    if (y->newest[0] == NONE)
        return fprintf(stderr, "k48yaftl: no data superblock of iOS's to compare with\n"), -1;
    if (yv_read(y->newest[0] * PPSB, ybuf, m, NULL) != 1)
        return fprintf(stderr, "k48yaftl: superblock %u's page 0 unreadable\n", y->newest[0]), -1;
    user_meta(want, le32(m), le32(m + 4));
    printf("iOS's newest user page (superblock %u page 0): lpn %08x usn %08x b8 %02x type %02x: %s\n", y->newest[0],
           le32(m), le32(m + 4), m[8], m[9], memcmp(m, want, META_BYTES) ? "NOT this tool's model" : "as written here");
    if (memcmp(m, want, META_BYTES))
        return -1;
    for (int k = 0; k < 4 && y->newest[k] != NONE; k++) {
        int closed = 1;
        for (unsigned i = 0; i < NBTOC && closed; i++)
            closed = yv_read(y->newest[k] * PPSB + NUSER + i, ybuf, m, NULL) == 1;
        if (!closed)
            continue;
        uint8_t m0[META_BYTES];
        if (yv_read(y->newest[k] * PPSB, ybuf, m0, NULL) != 1)
            return fprintf(stderr, "k48yaftl: superblock %u's page 0 unreadable\n", y->newest[k]), -1;
        btoc_meta(want, le32(m0 + 4));
        for (unsigned i = 0; i < NBTOC; i++) {
            yv_read(y->newest[k] * PPSB + NUSER + i, ybuf, m, NULL);
            printf("iOS's BTOC page %u of superblock %u: lpn %08x usn %08x b8 %02x type %02x (written here: lpn "
                   "%08x usn %08x b8 %02x type %02x)\n", i, y->newest[k], le32(m), le32(m + 4), m[8], m[9],
                   le32(want), le32(want + 4), want[8], want[9]);
            if (!btoc_meta_known(m, le32(m0 + 4)))
                return fprintf(stderr, "k48yaftl: iOS's BTOC metadata is in neither of iOS 5.1.1's forms\n"), -1;
        }
        return 0;
    }
    return fprintf(stderr, "k48yaftl: none of the 4 newest data superblocks has a readable BTOC\n"), -1;
}

static int yw_mark(struct yw *y)
{
    static uint8_t plain[MAX_PAGE] __attribute__((aligned(8))), enc[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t meta[12], m[META_BYTES];
    uint32_t row;
    if (y->marked)
        return 0;
    uint32_t src = y->C.set_off + marker_source(), dst = y->C.sb * PPSB + y->C.next;
    if (y->dry) {
        printf("dry run: would write the marker at superblock %u page %u (usn %08x, a copy of page %u)\n", y->C.sb,
               y->C.next, y->C.W + 1, src);
        return 0;
    }
    if (y->C.next != y->C.set_off + CTXN || ctx_plain(y->C.sb, src, plain, m) != 1 || m[9] != T_CTX ||
        le32(m + 4) != y->C.W)
        return fprintf(stderr, "k48yaftl: the context changed since it was read: no marker\n"), -1;
    if (yv_read(dst, ybuf, m, &row) != 2)
        return fprintf(stderr, "k48yaftl: the marker's page is not erased\n"), -1;
    yv_allow(dst);
    aese_cbc(EK_META, row, plain, enc, G.c->page);
    marker_meta(meta, y->C.W);
    if (yv_prog(dst, enc, meta) || verify_vpn(dst, plain, meta, DK_META, 0))
        return -1;
    y->marked = 1;
    if (y->verbose)
        printf("marker written and read back: superblock %u page %u\n", y->C.sb, y->C.next);
    return 0;
}

static int yw_open(struct yw *y, uint32_t want)
{
    uint32_t sb = NONE;
    if (CY.on && !y->sbs && want == NONE) {     /* carry mode: iOS's open user block goes on */
        if (yw_mark(y))
            return -1;
        carry_allow(CY.lub);
        y->sb = CY.lub;
        y->sbs++;
        y->usn = y->base;
        y->base += 16;
        y->off = CY.lused;
        y->open = 1;
        y->carried = 1;
        if (sbstate)
            sbstate[y->sb] = SB_OPEN;
        memset(y->toc, 0xff, sizeof(y->toc));
        for (uint32_t i = 0; i < CY.lused; i++)
            y->toc[i] = CY.X.utoc[i];
        return 0;
    }
    if (y->nfree <= yw_keep)
        return fprintf(stderr, "k48yaftl: only %u free superblocks (%u are kept for iOS): not taking one\n",
                       y->nfree, yw_keep), -1;
    if (want != NONE)
        sb = yv_free_ok(want) && yv_free_full(want) ? want : NONE;
    else
        for (uint32_t k = 1; k < NSB && sb == NONE; k++) {
            uint32_t s = (y->last_sb + NSB - k) % NSB;  /* downwards from the last one, round */
            if (s && yv_free_ok(s) && yv_free_full(s))
                sb = s;
        }
    if (sb == NONE)
        return fprintf(stderr, "k48yaftl: no free superblock passes the checks\n"), -1;
    y->last_sb = sb;
    if (y->verbose) {
        printf("superblock %u, usn %08x%s\n", sb, y->base, y->sbs ? "" : ":");
#ifndef K48YAFTL_SIM
        if (!y->sbs)                            /* the first one's banks; the others are alike */
            sb_free_ok(sb, 1);
#endif
    }
    if (yw_mark(y))
        return -1;
    if (!y->dry && yv_erase(sb))
        return -1;
    carry_open(sb);
    y->sb = sb;
    y->sbs++;
    y->carried = 0;
    y->usn = y->base;
    y->base += 16;
    y->off = 0;
    y->open = 1;
    y->nfree--;
    if (sbstate) {
        sbstate[sb] = SB_OPEN;
        sbvalid[sb] = 0;
    }
    memset(y->toc, 0xff, sizeof(y->toc));
    return 0;
}

static void yw_give_up(struct yw *y)
{
    carry_off("a superblock was given up");
    if (sbstate)
        sbstate[y->sb] = SB_GIVEN_UP;
    y->open = 0;
    y->failed++;
}

static int yw_close(struct yw *y)
{
    static uint8_t plain[MAX_BTOC * MAX_PAGE] __attribute__((aligned(8))), enc[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t meta[12];
    if (!y->open || y->off != NUSER)
        return 0;                               /* partial: stays open, no BTOC */
    if (!y->dry) {
        btoc_encode(y->toc, NUSER, plain);
        if (y->carried)                         /* iOS's block, opened before its last mount */
            put_meta(meta, 0, 0, 0, T_BTOC);
        else
            btoc_meta(meta, y->usn);            /* the superblock's pages all carry y->usn */
        for (unsigned i = 0; i < NBTOC; i++) {
            uint32_t vpn = y->sb * PPSB + NUSER + i;
            aese_cbc(EK_META, yv_row(vpn), plain + i * G.c->page, enc, G.c->page);
            if (yv_prog(vpn, enc, meta) || verify_vpn(vpn, plain + i * G.c->page, meta, DK_META, 0)) {
                /* its pages stay mapped and readable; without a BTOC iOS's restore reads them
                 * one by one and copies them out */
                fprintf(stderr, "k48yaftl: superblock %u's BTOC failed: superblock given up\n", y->sb);
                yw_give_up(y);
                return -1;
            }
        }
    }
    if (y->verbose)
        printf("superblock %u full: BTOC written\n", y->sb);
    if (sbstate)
        sbstate[y->sb] = SB_CLOSED;
    y->open = 0;
    return 0;
}

/* the next page of the open superblock for LPN: PLAIN, new data encrypted here, only into
 * the chunks the command allows -- or RAW, the GC's copy of a page as the flash holds it
 * (a user page's encryption follows its LPN, not its place), of any LPN */
static int yw_put_enc(struct yw *y, uint32_t lpn, const uint8_t *plain, const uint8_t *raw)
{
    static uint8_t enc[MAX_PAGE] __attribute__((aligned(8)));
    static unsigned full_said;
    uint8_t meta[12];
    if (raw ? !y->in_gc || lpn >= NLPN : !lpn_ok(lpn))
        return fprintf(stderr, "k48yaftl: LPN 0x%x is not one this command may write\n", lpn), -1;
    if (map_fault_bad)
        return -1;
    if (!y->open && y->gc && !y->in_gc && !y->dry) {
        if (y->nfree <= gc_floor)
            yw_gc(y);                           /* may leave a superblock open, holding its copies */
        if (!y->open && y->nfree <= gc_floor) {
            if (full_said++ < 8)
                fprintf(stderr, "k48yaftl: %u free superblocks and nothing the GC can give back: no room for new "
                        "data\n", y->nfree);
            return -1;
        }
    }
    if (!y->open && yw_open(y, NONE))
        return -1;
    uint32_t vpn = y->sb * PPSB + y->off;
    if (!y->dry) {
        const uint8_t *e = raw;
        if (!e) {
            aese_cbc(EK_USER, lpn, plain, enc, G.c->page);
            e = enc;
        }
        user_meta(meta, lpn, y->usn);
        if (yv_prog(vpn, e, meta) ||
            (y->verify && (raw ? verify_raw(vpn, raw, meta) : verify_vpn(vpn, plain, meta, DK_USER, lpn)))) {
            /* never a hole to write past: iOS's restore takes the newest open superblock only
             * up to its first bad page.  This one is given up; the next write opens another. */
            fprintf(stderr, "k48yaftl: page %u of superblock %u failed: superblock given up\n", y->off, y->sb);
            yw_give_up(y);
            return -1;
        }
        uint32_t old = l2v_get(lpn);
        carry_put(lpn, vpn, raw != NULL);
        l2v_set(lpn, vpn);
        if (sbstate) {
            sbvalid[y->sb]++;
            if (old != NONE && sbvalid[old / PPSB])
                sbvalid[old / PPSB]--;
        }
        y->pages++;
    }
    y->toc[y->off++] = lpn;
    if (y->off == NUSER)
        yw_close(y);                            /* a failed BTOC gives the superblock up, not this page */
    return 0;
}

static int yw_put(struct yw *y, uint32_t lpn, const uint8_t *plain)
{
    return yw_put_enc(y, lpn, plain, NULL);
}

/* ---- room within a session: the GC ----------------------------------------------------
 * iOS frees superblocks only when it runs, and this unit has few free (about 6 by
 * yw_init's count), so a session writing more than that needs its own GC.  A victim is a
 * closed user superblock -- its BTOC reads -- that is not a control superblock and not the
 * one open here, whoever wrote its pages (iOS's Data included: moving them is what an
 * FTL's GC does): the one with the fewest pages the map points at, fewer than 3/4 of its
 * user pages.  Those are copied as they are into the open superblock with this session's
 * usn, each read back; then the map must point at none of the victim's pages, and only
 * then is it erased.  The copies' usn is above the victim's, so iOS's restore takes them
 * wherever a power cut stops this: before the erase both exist and the newer wins, after
 * it only the copy is left.
 *
 * The numbers, in free superblocks as yw_init counts them:
 *  - KEEP_FREE (4): no superblock is ever taken below it, the GC's own included;
 *  - GC_FLOOR = KEEP_FREE + 2: a new data write never takes a superblock that would leave
 *    GC_FLOOR or fewer.  The two between are the GC's room: a victim's copies fill less
 *    than one superblock, and a victim is taken only when its copies fit what is open
 *    plus what may still be taken;
 *  - so when a data write needs a superblock and GC_FLOOR or fewer are free, the GC first
 *    gives back up to 2 victims aiming at GC_FLOOR + 2 free (a few seconds of copying at
 *    most), then as many as it takes to be above GC_FLOOR; with no victim left the write
 *    fails (EIO) rather than eat into the GC's room;
 *  - serve: `echo N > /run/ios/gc` gives back N more at the next quiet second. */

/* SB's BTOC, decrypted into TOC (NUSER LPNs); -1 when a BTOC page does not read as one */
static int gc_toc(uint32_t sb, uint32_t *toc)
{
    static uint8_t raw[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t m[META_BYTES];
    uint32_t row;
    for (unsigned i = 0; i < NBTOC; i++) {
        if (yv_read(sb * PPSB + NUSER + i, raw, m, &row) != 1 || !(m[9] & T_BTOC) || (m[9] & T_INDEX))
            return -1;
        aesf_cbc(DK_META, row, raw, (uint8_t *)toc + i * G.c->page, G.c->page);
    }
    return 0;
}

/* sbinfo from the flash, as build_map records it, for an engine whose map was made
 * otherwise (the simulator's) */
static int sb_survey(void)
{
    static uint32_t toc[MAX_BTOC * MAX_PAGE / 4];
    uint8_t m[META_BYTES];
    free(sbinfo);
    sbinfo = calloc(NSB, sizeof(*sbinfo));
    if (!sbinfo)
        return -1;
    for (uint32_t sb = 0; sb < NSB; sb++) {
        int st = -1;
        uint32_t off = 0;
        for (; off < TB && st < 1; off++)
            st = yv_read(sb * PPSB + off, ybuf, m, NULL);
        if (st < 1)
            continue;
        sbinfo[sb] = (struct sbinfo){ le32(m + 4), NONE, (uint8_t)st, (uint8_t)(off - 1), m[9], 0, 0 };
        if (st != 1 || m[9] == 0xff || !IS_USER(m[9]) || (sbinfo[sb].btoc = !gc_toc(sb, toc)))
            continue;
        sbinfo[sb].scanned = 1;
        for (uint32_t p = 0; p < NUSER; p++)
            if (yv_read(sb * PPSB + p, ybuf, m, NULL) == 1 && le32(m + 4) != NONE &&
                (sbinfo[sb].pmax == NONE || le32(m + 4) > sbinfo[sb].pmax))
                sbinfo[sb].pmax = le32(m + 4);
    }
    return 0;
}

/* the candidates (closed user superblocks, control ones and unreadable BTOCs left out) and
 * their current pages, through the map; the GC on from here.  From sbinfo the candidates'
 * current pages are counted over the map, whose every page in a closed superblock came from
 * that superblock's BTOC: the same count as the BTOCs give. */
static int gc_setup(struct yw *y)
{
    static uint32_t toc[MAX_BTOC * MAX_PAGE / 4];
    uint8_t m[META_BYTES];
    unsigned n = 0, skipped = 0;
    uint64_t cur = 0;
    free(sbstate);
    free(sbvalid);
    sbstate = calloc(NSB, 1);
    sbvalid = calloc(NSB, sizeof(*sbvalid));
    if (!sbstate || !sbvalid) {
        free(sbstate);
        free(sbvalid);
        sbstate = NULL;
        sbvalid = NULL;
        return fprintf(stderr, "k48yaftl: no memory for the GC\n"), -1;
    }
    for (uint32_t sb = 0; sb < NSB; sb++) {
        int st = -1;
        if (is_ctrl(sb))
            continue;
        if (sbinfo && sbinfo[sb].st) {
            if (sbinfo[sb].st != 1 || !IS_USER(sbinfo[sb].type))
                continue;
            if (!sbinfo[sb].btoc) {
                skipped++;
                continue;
            }
            sbstate[sb] = SB_CLOSED;
            n++;
            continue;
        }
        for (uint32_t off = 0; off < TB && st < 1; off++)
            st = yv_read(sb * PPSB + off, ybuf, m, NULL);
        if (st != 1 || !IS_USER(m[9]))
            continue;
        if (gc_toc(sb, toc)) {
            skipped++;
            continue;
        }
        uint32_t v = 0;
        for (uint32_t off = 0; off < NUSER; off++)
            v += toc[off] != NONE && l2v_get(toc[off]) == sb * PPSB + off;
        sbstate[sb] = SB_CLOSED;
        sbvalid[sb] = v;
        n++;
        cur += v;
    }
    if (sbinfo && map_ctx_W)                    /* the map is read as used: iOS's counts */
        for (uint32_t sb = 0; sb < NSB; sb++) {
            if (sbstate[sb] == SB_CLOSED && sbinfo[sb].st)
                sbvalid[sb] = ctx_vd[sb], cur += ctx_vd[sb];
        }
    else if (sbinfo)
        for (uint32_t i = 0; i < NMB; i++)
            for (uint32_t j = 0; l2v[i] && j < MB_LPNS; j++) {
                uint32_t v = l2v[i][j], sb = v / PPSB;
                if (v != NONE && v % PPSB < NUSER && sb < NSB && sbstate[sb] == SB_CLOSED &&
                    !(sbinfo[sb].st != 1 || !IS_USER(sbinfo[sb].type) || !sbinfo[sb].btoc)) {
                    sbvalid[sb]++;
                    cur++;
                }
            }
    y->gc = 1;
    if (y->verbose)
        printf("GC: %u closed user superblocks (%llu MB current), %u without a readable BTOC left alone; new data "
               "keeps more than %u free, the GC more than %u\n", n, (unsigned long long)(cur * G.c->page >> 20),
               skipped, gc_floor, yw_keep);
    return 0;
}

/* the candidate with the fewest current pages, under 3/4 of a superblock, whose copies fit
 * what may still be written; none with no current page before this session has a page of
 * its own on the flash (until then iOS's own open superblock may be the newest, which its
 * restore reads only up to its first hole) */
static uint32_t gc_pick(const struct yw *y)
{
    uint32_t best = NONE;
    uint64_t room = (y->open ? NUSER - y->off : 0) + (uint64_t)(y->nfree > yw_keep ? y->nfree - yw_keep : 0) * NUSER;
    for (uint32_t sb = 0; sb < NSB; sb++)
        if (sbstate[sb] == SB_CLOSED && sbvalid[sb] < NUSER * 3 / 4 && sbvalid[sb] <= room &&
            (sbvalid[sb] || y->pages) && (best == NONE || sbvalid[sb] < sbvalid[best]))
            best = sb;
    return best;
}

static int gc_one(struct yw *y, uint32_t v)
{
    static uint32_t toc[MAX_BTOC * MAX_PAGE / 4];
    static uint8_t raw[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t m[META_BYTES];
    uint32_t moved = 0;
    if (gc_toc(v, toc)) {
        sbstate[v] = SB_NOT;
        return fprintf(stderr, "k48yaftl: GC: superblock %u's BTOC does not read: left alone\n", v), -1;
    }
    for (uint32_t off = 0; off < NUSER; off++) {
        uint32_t lpn = toc[off], vpn = v * PPSB + off;
        if (lpn == NONE || l2v_get(lpn) != vpn)
            continue;
        /* copied only as this tool writes user pages: {LPN, usn, 0, 0x10} */
        if (yv_read(vpn, raw, m, NULL) != 1 || m[9] != T_USER || m[8] || le32(m) != lpn) {
            sbstate[v] = SB_NOT;
            return fprintf(stderr, "k48yaftl: GC: superblock %u page %u (LPN 0x%x) does not read back as listed: "
                           "left alone\n", v, off, lpn), -1;
        }
        if (yw_put_enc(y, lpn, NULL, raw))
            return -1;                          /* the copy's place failed, not this one: again later */
        moved++;
    }
    for (uint32_t off = 0; off < NUSER; off++)
        if (toc[off] != NONE && l2v_get(toc[off]) == v * PPSB + off) {
            sbstate[v] = SB_NOT;
            return fprintf(stderr, "k48yaftl: GC: superblock %u page %u still current after the copies: left "
                           "alone\n", v, off), -1;
        }
    if (map_fault_bad) {
        sbstate[v] = SB_NOT;
        return fprintf(stderr, "k48yaftl: GC: superblock %u left alone: the map is not whole\n", v), -1;
    }
    sbstate[v] = SB_NOT;
    sbvalid[v] = 0;
    carry_erase(v);
    if (yv_erase(v))
        return -1;
    y->nfree++;
    gst.victims++;
    gst.moved += moved;
    if (y->verbose)
        printf("GC: superblock %u: %u current page(s) moved, then erased; %u free\n", v, moved, y->nfree);
    return 0;
}

/* up to MAX victims while fewer than UNTIL superblocks are free; nothing is erased before
 * iOS's marker */
static void yw_gc_run(struct yw *y, uint32_t max, uint32_t until)
{
    if (!y->gc || y->in_gc || y->dry)
        return;
    y->in_gc = 1;
    gst.runs++;
    if (yw_mark(y) == 0)
        for (uint32_t k = 0; k < max && y->nfree < until && !ystop; k++) {
            uint32_t v = gc_pick(y);
            if (v == NONE)
                break;
            if (gc_one(y, v))
                gst.failed++;
        }
    y->in_gc = 0;
}

static void yw_gc(struct yw *y)
{
    yw_gc_run(y, 2, gc_floor + 2);
    if (!y->open && y->nfree <= gc_floor)
        yw_gc_run(y, NSB, gc_floor + 1);
}

/* ---- the test pattern: "iPad1-K48-YAFTL1", lpn, seed, then xorshift32 words ------------- */

static void lpn_pattern(uint32_t lpn, uint32_t seed, uint8_t *page)
{
    uint32_t *w = (uint32_t *)page, x = seed ^ lpn * 0x9e3779b9u;
    if (!x)
        x = 0x93;
    memcpy(page, "iPad1-K48-YAFTL1", 16);
    w[4] = lpn;
    w[5] = seed;
    for (unsigned i = 6; i < G.c->page / 4u; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        w[i] = x;
    }
}

/* ---- LwVM: iOS's checks, and which chunks a command may write ---------------------------
 * The rules are LightweightVolumeManager's of iOS 6.1.3 (k93-nand-write.md 6): a table
 * failing one makes iOS publish no partition at all.  UNVERIFIED (iOS 5): every rule
 * below except the ones the iPad 1's own table shows -- the 6A9088CF magic and its CRC,
 * partitions from 2 blocks + 0x4000 = 0x6000 (System begins there), Data ending exactly
 * at 0x6000 + (n - 8) chunks, the backup copy at LPN 4095.  BLOCK is the disk's block
 * size, one LPN (4 KiB here, 8 KiB on the K93). */

static const char *lwvm_check(const uint8_t *h, uint64_t media, uint32_t block)
{
    static char msg[160];
    static uint8_t z[0x1000];
    if (memcmp(h, LWVM_MAGIC[0], 16) && memcmp(h, LWVM_MAGIC[1], 16))
        return "LwVM: media header mismatch";
    if (!memcmp(h, LWVM_MAGIC[0], 16)) {
        memcpy(z, h, 0x1000);
        memset(z + 0x2c, 0, 4);
        if (crc32_ieee(0, z, 0x1000) != le32(h + 0x2c))
            return "media header failed validation (CRC)";
    }
    if (!media || le64(h + 0x20) != media)
        return "LwVM: media size mismatch";
    unsigned shift = 0;
    for (uint64_t x = (media - 1) >> 10; x; x >>= 1)
        shift++;
    uint64_t ch = 1ull << shift, n = media >> shift, first = 2ull * block + 0x4000;
    if (n < 9 || n > 1024)
        return "LwVM: chunk count out of range";
    uint64_t last = first + ((n - 8) << shift);
    uint32_t cnt = le32(h + 0x28);
    const uint8_t *m8 = h + 0x800;
#define MAPV(c) ((uint32_t)m8[2 * (c)] | (uint32_t)m8[2 * (c) + 1] << 8)
    if (cnt > 8)
        return "LwVM: illegal partition count";
    for (uint32_t i = 0; i < cnt; i++) {
        const uint8_t *r = h + 0x200 + i * 0x80;
        uint64_t b = le64(r + 0x20), e = le64(r + 0x28);
        int tz = 1, iz = 1;
        for (int k = 0; k < 16; k++)
            tz &= !r[k], iz &= !r[16 + k];
        if (tz || iz || b < first || e > last || e <= b || b % block || e % block) {
            snprintf(msg, sizeof msg, "LwVM: partition %u: type/identity zero, out of %#llx-%#llx, empty or not "
                     "aligned", i, (unsigned long long)first, (unsigned long long)last);
            return msg;
        }
        for (uint32_t j = 0; j < i; j++) {
            const uint8_t *q = h + 0x200 + j * 0x80;
            if (e > le64(q + 0x20) && b < le64(q + 0x28)) {
                snprintf(msg, sizeof msg, "LwVM: partition %u overlaps partition %u", i, j);
                return msg;
            }
        }
        uint64_t need = (e - 1 - b + ch) >> shift;
        for (uint64_t L = 0; L < need; L++) {
            uint32_t want = (uint32_t)(L & 0x3ff) | (i & 0xf) << 12, seen = 0;
            for (uint64_t c = 1; c < n; c++)
                seen += MAPV(c) == want;
            if (seen != 1) {
                snprintf(msg, sizeof msg, "LwVM: partition %u missing chunk 0x%04llx", i, (unsigned long long)L);
                return msg;
            }
        }
        for (unsigned c = 0; c < 1024; c++)
            if (MAPV(c) >> 12 == i && (MAPV(c) & 0x3ff) >= need) {
                snprintf(msg, sizeof msg, "kernel PANIC at boot: partition %u's logical chunk %u", i, MAPV(c) & 0x3ff);
                return msg;
            }
    }
    for (uint32_t i = cnt; i < 8; i++)
        for (int k = 0; k < 0x30; k++)
            if (h[0x200 + i * 0x80 + k]) {
                snprintf(msg, sizeof msg, "LwVM: partition %u orphaned", i);
                return msg;
            }
    if (MAPV(0) != 0xf000)
        return "LwVM: chunk zero not marked reserved";
    for (uint64_t c = 1; c < n; c++) {
        uint32_t v = MAPV(c), pi = v >> 12;
        if (v == 0xf111)
            continue;
        if (pi >= cnt) {
            snprintf(msg, sizeof msg, "LwVM: chunk 0x%04llx claims nonexistent partition (0x%04x)",
                     (unsigned long long)c, v);
            return msg;
        }
        const uint8_t *r = h + 0x200 + pi * 0x80;
        if ((uint64_t)(v & 0x3ff) << shift > le64(r + 0x28) - le64(r + 0x20)) {
            snprintf(msg, sizeof msg, "LwVM: chunk 0x%04llx assigned to invalid partition offset (0x%04x)",
                     (unsigned long long)c, v);
            return msg;
        }
    }
    for (unsigned c = n; c < 1024; c++)
        if (MAPV(c) != 0xf3ff) {
            snprintf(msg, sizeof msg, "LwVM: chunk 0x%04x not invalid (0x%04x)", c, MAPV(c));
            return msg;
        }
#undef MAPV
    return NULL;
}

/* the live table (LPN 0) and its chunk map */
static uint8_t lv_hdr[MAX_PAGE];
static uint16_t lv_map[1024];
static unsigned lv_n;

static int lv_read(void)
{
    if (read_lpn(0, lv_hdr) || lwvm_parse(lv_hdr, &LW) || (LW.kind == 1 && !LW.crc_ok))
        return fprintf(stderr, "k48yaftl: no valid LwVM table at LPN 0\n"), -1;
    for (int c = 0; c < 1024; c++)
        lv_map[c] = le16(lv_hdr + 0x800 + 2 * c);
    lv_n = (unsigned)(LW.media >> LW.chunk_bits);
    wchunk_bits = LW.chunk_bits;
    uint32_t media_lpns = (uint32_t)(LW.media / G.c->page);
    if (media_lpns < lpn_limit)
        lpn_limit = media_lpns;
    printf("LwVM: media %llu bytes (%u LPNs), %u chunks of %llu MB; YAFTL's disk %u LPNs; writes below LPN %u\n",
           (unsigned long long)LW.media, media_lpns, lv_n, (unsigned long long)(LW.chunk >> 20),
           disk_lpns(NSB, NUSER, G.c->page, PPSB), lpn_limit);
    return 0;
}

/* the chunk of LPN: 0 LwVM's header, 1 free, 2 a partition (*name), -1 past the media */
static int lv_chunk(uint32_t lpn, const char **name)
{
    uint64_t c = (uint64_t)lpn * G.c->page >> LW.chunk_bits;
    *name = "";
    if (c >= lv_n || c >= 1024)
        return -1;
    uint16_t v = lv_map[c];
    if (v == LWVM_HDR)
        return 0;
    if (v == LWVM_FREE || v == 0xf111)
        return 1;
    *name = (v >> 12) < (unsigned)LW.n ? LW.parts[v >> 12].name : "?";
    return 2;
}

/* ---- commands --------------------------------------------------------------------------- */

/* the hardware, the VSVFL, the geometry this tool knows; MAP: the reader's map too */
static int yopen(int map)
{
    if (setup(1, 0) || vfl_open(0))
        return -1;
    CTXN = ctx_set_pages(PPSB, G.c->page, NSB);
    if (NSB != 1952 || NBTOC != 2 || PPSB != 2048 || CTXN != 16) {
        fprintf(stderr, "k48yaftl: %u superblocks of %u pages, %u BTOC pages, context sets of %u: not the iPad 1 "
                "layout this tool knows (1952, 2048, 2, 16)\n", NSB, PPSB, NBTOC, CTXN);
        return -1;
    }
    lpn_limit = disk_lpns(NSB, NUSER, G.c->page, PPSB);
    memset(wchunk, 0, sizeof(wchunk));
    return map ? build_map(1) : 0;
}

/* the usual terminating signals are ignored while the tool writes: it stops at its end */
static void write_hold(void)
{
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
}

/* every page of a control superblock: runs of the same type, the newest context page shown */
static void control_sb(uint32_t sb)
{
    static uint8_t dec[MAX_PAGE];
    uint8_t m[META_BYTES];
    uint32_t row, run_from = 0, written = 0, lastctx = NONE;
    int last_type = -1, run = 0;
    printf("  control superblock %u:\n", sb);
    /* pages are programmed in order: the first erased one ends what was written */
    for (uint32_t off = 0; off <= PPSB; off++) {
        int st = off < PPSB ? read_vpn(sb * PPSB + off, pdata, m, &row) : 2;
        int ty = st == 1 ? m[9] : st == 2 ? 0x100 : 0x300;
        if (ty != last_type || st == 2) {
            if (run) {
                if (last_type < 0x100)
                    printf("    off %4u-%4u  type %02x\n", run_from, off - 1, last_type);
                else if (last_type == 0x300)
                    printf("    off %4u-%4u  unreadable\n", run_from, off - 1);
            }
            last_type = ty;
            run_from = off;
            run = 1;
        }
        if (st == 2) {
            if (off < PPSB)
                printf("    off %4u-%4u  erased\n", off, PPSB - 1);
            break;
        }
        written++;
        if (st == 1 && m[9] == T_CTX)
            lastctx = off;
    }
    printf("    %u pages written\n", written);
    if (lastctx != NONE) {
        uint32_t vpn = sb * PPSB + lastctx;
        int st = read_vpn(vpn, pdata, m, &row);
        meta_line(vpn, st, m);
        aesf_cbc(DK_META, row, pdata, dec, G.c->page);
        for (unsigned o = 0; o < 0x100; o += 32) {
            char tag[32];
            snprintf(tag, sizeof tag, "      ctx +%03x  ", o);
            hexline(tag, dec + o, 32);
        }
    }
}

static void user_sb(uint32_t sb)
{
    static uint8_t toc[MAX_BTOC * MAX_PAGE];
    uint8_t m[META_BYTES], ty;
    printf("  superblock %u:\n", sb);
    for (uint32_t off = 0; off < PPSB; off++) {
        if (off == 8 && PPSB > 24)
            off = PPSB - 8, printf("    ...\n");
        int st = read_vpn(sb * PPSB + off, pdata, m, NULL);
        meta_line(sb * PPSB + off, st, m);
    }
    if (read_btoc(sb, toc, &ty)) {
        printf("    no BTOC (a BTOC page reads as type %02x)\n", ty);
        return;
    }
    unsigned listed = 0, ff = 0, mism = 0, checked = 0;
    for (uint32_t off = 0; off < NUSER; off++) {
        if (le32(toc + 4 * off) == NONE)
            ff++;
        else
            listed++;
    }
    for (uint32_t off = 0; off < 64 && off < NUSER; off++) {
        if (read_vpn(sb * PPSB + off, pdata, m, NULL) == 1) {
            checked++;
            mism += le32(m) != le32(toc + 4 * off);
        }
    }
    printf("    BTOC (%u pages): %u LPNs listed, %u FFFFFFFF; vs metadata of the first %u pages: %u differ\n", NBTOC,
           listed, ff, checked, mism);
    hexline("      toc +0000  ", toc, 32);
    unsigned tail = 4 * NUSER;
    printf("      bytes %u..%u after the list:", tail, NBTOC * G.c->page - 1);
    for (unsigned i = tail; i < NBTOC * G.c->page && i < tail + 64; i++)
        printf(" %02x", toc[i]);
    printf("\n");
}

static int cmd_inspect(char **argv, int argc)
{
    uint8_t m[META_BYTES];
    if (yopen(0))
        return 1;
    printf("YAFTL: %u superblocks of %u pages (%u user, %u BTOC; %u CEs x %u banks); context sets of %u pages; "
           "control superblocks", NSB, PPSB, NUSER, NBTOC, NCE, BPC, CTXN);
    for (unsigned c = 0; c < NCE; c++)
        printf(" %u %u %u%s", V[c].ctrl[0], V[c].ctrl[1], V[c].ctrl[2], c + 1 < NCE ? " /" : "\n");
    uint32_t umax = 0, umaxsb = NONE, nu = 0, nf = 0, top[3] = { NONE, NONE, NONE }, topu[3] = { 0, 0, 0 };
    for (uint32_t sb = 0; sb < NSB; sb++) {
        int st = -1;
        for (uint32_t off = 0; off < TB && st < 1; off++)
            st = read_vpn(sb * PPSB + off, pdata, m, NULL);
        if (st == 2 || (st == 1 && m[9] == 0xff)) {
            nf++;
            continue;
        }
        if (st != 1) {
            printf("  sb %u: first pages unreadable\n", sb);
            continue;
        }
        uint32_t u = le32(m + 4);
        if (IS_USER(m[9])) {
            nu++;
            if (u > umax)
                umax = u, umaxsb = sb;
            for (int k = 0; k < 3; k++)
                if (top[k] == NONE || u > topu[k]) {
                    for (int j = 2; j > k; j--)
                        top[j] = top[j - 1], topu[j] = topu[j - 1];
                    top[k] = sb, topu[k] = u;
                    break;
                }
        } else {
            printf("  sb %4u: first page type %02x lpn %08x usn %08x b8 %02x%s\n", sb, m[9], le32(m), u, m[8],
                   is_ctrl(sb) ? "  (control)" : "");
        }
    }
    printf("user superblocks %u (newest usn %08x in sb %d), free %u (%u are never taken)\n", nu, umax,
           umaxsb == NONE ? -1 : (int)umaxsb, nf, KEEP_FREE);
    for (unsigned c = 0; c < NCE; c++)
        for (int i = 0; i < 3; i++) {
            uint32_t sb = V[c].ctrl[i], seen = 0;
            for (unsigned c2 = 0; c2 < c * 3 + i; c2++)
                seen |= V[c2 / 3].ctrl[c2 % 3] == sb;
            if (sb < NSB && !seen)
                control_sb(sb);
        }
    for (int k = 0; k < 3; k++)
        if (top[k] != NONE)
            user_sb(top[k]);
    for (int i = 0; i < argc; i++)
        user_sb((uint32_t)strtoul(argv[i], NULL, 0));
    return 0;
}

static int cmd_ctl(void)
{
    struct ctl C;
    if (yopen(0))
        return 1;
    printf("context sets of %u pages (slots of %u), the marker a copy of set page %u\n", CTXN, CTXN + 1,
           marker_source());
    return ctl_find(&C, 1) != 0;
}

/* SB's written pages from FROM: metadata and the first BYTES bytes decrypted (user pages
 * with the user key and their LPN, the others with the META key and their row) */
static int cmd_pages(char **argv, int argc)
{
    static uint8_t dec[MAX_PAGE];
    uint8_t m[META_BYTES];
    uint32_t row;
    if (argc < 1 || yopen(0))
        return 1;
    uint32_t sb = strtoul(argv[0], NULL, 0), from = argc > 1 ? strtoul(argv[1], NULL, 0) : 0;
    uint32_t n = argc > 2 ? strtoul(argv[2], NULL, 0) : PPSB, bytes = argc > 3 ? strtoul(argv[3], NULL, 0) : 64;
    if (sb >= NSB)
        return fprintf(stderr, "k48yaftl: superblock %u is past %u\n", sb, NSB), 1;
    for (uint32_t off = from; off < PPSB && off < from + n; off++) {
        int st = read_vpn(sb * PPSB + off, pdata, m, &row);
        if (st == 2) {
            printf("off %4u  erased\n", off);
            continue;
        }
        if (st < 1) {
            printf("off %4u  unreadable %d\n", off, st);
            continue;
        }
        printf("off %4u  lpn %08x usn %08x b8 %02x type %02x\n", off, le32(m), le32(m + 4), m[8], m[9]);
        aesf_cbc(IS_USER(m[9]) ? DK_USER : DK_META, IS_USER(m[9]) ? le32(m) : row, pdata, dec, G.c->page);
        for (uint32_t o = 0; o < bytes && o < G.c->page; o += 32) {
            char tag[24];
            snprintf(tag, sizeof tag, "    +%04x  ", o);
            hexline(tag, dec + o, bytes - o < 32 ? bytes - o : 32);
        }
    }
    return 0;
}

/* before any write: the context, the usn, iOS's metadata model, the encoder on iOS's pages */
static int write_check(struct yw *y)
{
    if (yw_init(y, 1) || model_check(y) ||
        enc_check(y->newest[0] * PPSB, y->C.sb * PPSB + y->C.set_off + marker_source()))
        return -1;
    return 0;
}

static int write_prepare(struct yw *y, int dry)
{
    if (write_check(y))
        return -1;
    y->dry = dry;
    if (!dry)
        write_hold();
    return 0;
}

/* write-test START SEED [--dry] [--sb N]: the marker, then one whole superblock of the
 * pattern for LPNs START..START+NUSER-1, in chunks LwVM marks free */
static int cmd_write_test(char **argv, int argc)
{
    static uint8_t plain[MAX_PAGE] __attribute__((aligned(8)));
    struct yw y;
    if (argc < 2)
        return fprintf(stderr, "usage: k48yaftl write-test START SEED [--dry] [--sb N]\n"), 1;
    uint32_t start = strtoul(argv[0], NULL, 0), seed = strtoul(argv[1], NULL, 0), want_sb = NONE;
    int dry = 0;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--dry"))
            dry = 1;
        else if (!strcmp(argv[i], "--sb") && i + 1 < argc)
            want_sb = strtoul(argv[++i], NULL, 0);
    }
    if (yopen(1) || lv_read())
        return 1;
    if (start < 1 || start + NUSER > lpn_limit)
        return fprintf(stderr, "k48yaftl: LPNs 0x%x..0x%x out of range\n", start, start + NUSER - 1), 1;
    for (uint32_t i = 0; i < NUSER; i++) {
        const char *name;
        if (lv_chunk(start + i, &name) != 1)
            return fprintf(stderr, "k48yaftl: LPN 0x%x is not in a free LwVM chunk (%s): the test writes only "
                           "there\n", start + i, *name ? name : "header or past the media"), 1;
        wchunk[(uint64_t)(start + i) * G.c->page >> LW.chunk_bits] = 1;
    }
    if (write_prepare(&y, dry))
        return 1;
    printf("plan: %s; LPNs 0x%x..0x%x (seed 0x%x), %u pages and %u BTOC pages\n",
           y.marked ? "no marker needed" : "the marker first", start, start + NUSER - 1, seed, NUSER, NBTOC);
    if (yw_open(&y, want_sb))
        return 1;
    uint64_t t0 = now_us();
    for (uint32_t off = 0; off < NUSER; off++) {
        lpn_pattern(start + off, seed, plain);
        if (yw_put(&y, start + off, plain))
            return fprintf(stderr, "k48yaftl: stopped at page %u\n", off), 1;
    }
    if (dry) {
        printf("dry run: nothing written\n");
        return 0;
    }
    printf("superblock %u: %u user pages and the BTOC programmed and read back (%.1f s)%s\n", y.sb, NUSER,
           (now_us() - t0) / 1e6, y.failed ? " -- with FAILURES" : "");
    return y.failed != 0 || y.open;
}

/* check START SEED: through the reader's map, every LPN of the test reads as its pattern */
static int cmd_ycheck(char **argv, int argc)
{
    static uint8_t got[MAX_PAGE], want[MAX_PAGE];
    if (argc < 2)
        return fprintf(stderr, "usage: k48yaftl check START SEED\n"), 1;
    if (yopen(1))
        return 1;
    uint32_t start = strtoul(argv[0], NULL, 0), seed = strtoul(argv[1], NULL, 0), bad = 0, n = NUSER;
    for (uint32_t i = 0; i < n; i++) {
        lpn_pattern(start + i, seed, want);
        if (read_lpn(start + i, got) || memcmp(got, want, G.c->page))
            if (bad++ < 5)
                fprintf(stderr, "LPN 0x%x: not the pattern (vpn %u)\n", start + i, l2v_get(start + i));
    }
    printf("check: %u of %u LPNs from 0x%x read back as the pattern\n", n - bad, n, start);
    return bad != 0;
}

static long file_pages(const char *name, FILE **fp)
{
    FILE *f = fopen(name, "rb");
    if (!f)
        return perror(name), -1;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    *fp = f;
    return len > 0 && len % G.c->page == 0 ? len / G.c->page : -1;
}

/* write-lpns START FILE [--expect OLD] [--dry]: FILE's pages to LPNs START.., in a fresh
 * superblock; never into Data; chunk 0 only with --expect */
static int cmd_write_lpns(char **argv, int argc)
{
    static uint8_t cur[MAX_PAGE], buf[MAX_PAGE] __attribute__((aligned(8)));
    struct yw y;
    const char *expect = NULL;
    FILE *f;
    int dry = 0;
    if (argc < 2)
        return fprintf(stderr, "usage: k48yaftl write-lpns START FILE [--expect OLD] [--dry]\n"), 1;
    uint32_t start = strtoul(argv[0], NULL, 0);
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--dry"))
            dry = 1;
        else if (!strcmp(argv[i], "--expect") && i + 1 < argc)
            expect = argv[++i];
    }
    if (yopen(1) || lv_read())
        return 1;
    long np = file_pages(argv[1], &f);
    if (np < 1 || np > (long)NUSER)
        return fprintf(stderr, "k48yaftl: %s: not 1..%u pages of %u bytes\n", argv[1], NUSER, G.c->page), 1;
    uint32_t n = (uint32_t)np;
    if (start + n > lpn_limit || start + n < start)
        return fprintf(stderr, "k48yaftl: LPNs 0x%x..0x%x past the disk\n", start, start + n - 1), 1;
    for (uint32_t i = 0; i < n; i++) {
        const char *name;
        int k = lv_chunk(start + i, &name);
        if (k < 0 || (k == 2 && !strcmp(name, "Data")) || (k == 0 && !expect))
            return fprintf(stderr, "k48yaftl: LPN 0x%x is in %s: not written%s\n", start + i,
                           k < 0 ? "no chunk of the media" : k == 0 ? "LwVM's chunk 0" : name,
                           k == 0 ? " without --expect" : ""), 1;
        wchunk[(uint64_t)(start + i) * G.c->page >> LW.chunk_bits] = 1;
    }
    if (expect) {
        FILE *e = fopen(expect, "rb");
        if (!e || fread(buf, 1, G.c->page, e) != G.c->page)
            return fprintf(stderr, "k48yaftl: cannot read %s\n", expect), 1;
        fclose(e);
        if (read_lpn(start, cur) || memcmp(cur, buf, G.c->page))
            return fprintf(stderr, "k48yaftl: LPN 0x%x is not what %s says it is now: stopping\n", start, expect), 1;
        printf("LPN 0x%x reads as %s: ok\n", start, expect);
    }
    if (write_prepare(&y, dry))
        return 1;
    printf("%s%u page(s) for LPNs 0x%x..0x%x\n", dry ? "dry run: " : "", n, start, start + n - 1);
    for (uint32_t i = 0; i < n; i++)
        if (fread(buf, 1, G.c->page, f) != G.c->page || yw_put(&y, start + i, buf))
            return 1;
    fclose(f);
    if (yw_close(&y) || dry)
        return dry ? 0 : 1;
    if (!(f = fopen(argv[1], "rb")))
        return perror(argv[1]), 1;
    unsigned bad = 0;
    for (uint32_t i = 0; i < n; i++)
        if (fread(buf, 1, G.c->page, f) != G.c->page || read_lpn(start + i, cur) || memcmp(cur, buf, G.c->page))
            bad++;
    fclose(f);
    printf("%u page(s) written to LPNs 0x%x.. in superblock %u (%s); read back through the map: %u differ\n", n,
           start, y.sb, y.open ? "left open, as iOS leaves its current one" : "closed", bad);
    return bad != 0;
}

/* lwvm-apply NEW OLD [--dry]: NEW into LPN 0 and its backup, if both hold OLD (or NEW) now
 * and NEW passes the check; nothing if both already hold NEW */
static int cmd_lwvm_apply(char **argv, int argc)
{
    static uint8_t neu[MAX_PAGE], old[MAX_PAGE], cur[MAX_PAGE], bak[MAX_PAGE];
    struct yw y;
    FILE *f;
    if (argc < 2)
        return fprintf(stderr, "usage: k48yaftl lwvm-apply NEW OLD [--dry]\n"), 1;
    int dry = argc > 2 && !strcmp(argv[2], "--dry");
    if (yopen(1) || lv_read())
        return 1;
    uint32_t pg = G.c->page;
    if (file_pages(argv[0], &f) != 1 || fread(neu, 1, pg, f) != pg || fclose(f))
        return fprintf(stderr, "k48yaftl: %s: not one %u-byte page\n", argv[0], pg), 1;
    if (file_pages(argv[1], &f) != 1 || fread(old, 1, pg, f) != pg || fclose(f))
        return fprintf(stderr, "k48yaftl: %s: not one %u-byte page\n", argv[1], pg), 1;
    /* the backup: the last LPN of chunk 0 -- LPN 4095 on this iPad, measured byte-identical to LPN 0 */
    const uint32_t BAK = (uint32_t)(LW.chunk / pg) - 1;
    if (read_lpn(0, cur) || read_lpn(BAK, bak))
        return fprintf(stderr, "k48yaftl: LPN 0 or %u unreadable\n", BAK), 1;
    const char *why = lwvm_check(neu, le64(cur + 0x20), pg);
    if (why)
        return fprintf(stderr, "k48yaftl: %s: iOS would refuse it: %s -- not written\n", argv[0], why), 1;
    printf("%s: passes the check\n", argv[0]);
    int main_new = !memcmp(cur, neu, pg), bak_new = !memcmp(bak, neu, pg);
    if (main_new && bak_new) {
        printf("LPN 0 and LPN %u already hold it: nothing to do\n", BAK);
        return 0;
    }
    if ((!main_new && memcmp(cur, old, pg)) || (!bak_new && memcmp(bak, old, pg)))
        return fprintf(stderr, "k48yaftl: LPN 0 or LPN %u is neither %s nor %s: not written\n", BAK, argv[1],
                       argv[0]), 1;
    printf("LPN 0: %s; backup LPN %u: %s\n", main_new ? "already the new table" : "the expected old table", BAK,
           bak_new ? "already the new table" : "the expected old table");
    wchunk[0] = 1;
    if (write_prepare(&y, dry))
        return 1;
    if (dry) {
        printf("dry run: would write%s%s\n", main_new ? "" : " LPN 0", bak_new ? "" : " and the backup");
        return 0;
    }
    if ((!main_new && yw_put(&y, 0, neu)) || (!bak_new && yw_put(&y, BAK, neu)) || yw_close(&y))
        return fprintf(stderr, "k48yaftl: WRITE FAILED: check LPN 0 and %u before booting iOS\n", BAK), 1;
    if (read_lpn(0, cur) || read_lpn(BAK, bak) || memcmp(cur, neu, pg) || memcmp(bak, neu, pg))
        return fprintf(stderr, "k48yaftl: the new table does NOT read back from both copies\n"), 1;
    printf("the new table is in LPN 0 and LPN %u (superblock %u), read back from both\n", BAK, y.sb);
    return 0;
}

/* K48YAFTL_SIM_SERVE: the host test of the requests (test/k48serve_test.c) */
#if !defined(K48YAFTL_SIM) || defined(K48YAFTL_SIM_SERVE)
/* ---- serve: LwVM partitions as NBD devices ------------------------------------------------
 *
 *   k48yaftl serve PART[:rw|:ro] ...
 *
 * /dev/nbd0.. in the order given, through the kernel's NBD ioctls: a socketpair per device,
 * NBD_DO_IT in a child, the requests served here one at a time.  Reads go through the
 * reader's map (an LPN never written reads as zeros).  ":rw" is Linux's and Nerves' alone: writes
 * go through the engine and its GC, every 4 KiB page programmed and read back before the
 * reply.  The device's block size is the page, so a write is whole pages, nothing waits in
 * RAM, and FLUSH (advertised, so the kernel orders its writes) finds nothing to do.  The
 * first write puts iOS's marker after its saved context (iOS's next boot restores its map
 * from the flash); nothing is written before.  SIGTERM / SIGINT act at an operation
 * boundary (k48nand.c's held signals; the idle loop passes one every second): the request
 * in progress finishes, the devices are disconnected, and the open superblock stays as
 * the writer leaves one, for iOS's restore to take up to its first hole.
 *
 * Nothing is read ahead of the kernel's requests: the CPU moves and decrypts every page,
 * so a page nobody asked for costs its reader as much time as it could ever save. */

#define SERVE_BUF       (1 << 20)
#define YEXP_MAX        8

struct yexp {
    struct part *p;
    int rw, nbd, sock;
    pid_t child;
    char dev[24];
};

static struct yw YW;
static uint64_t yst_rd, yst_wr;

static void on_stop(int s)
{
    (void)s;
    ystop = 1;
}

static int read_full(int fd, void *buf, size_t n)
{
    for (size_t got = 0; got < n;) {
        ssize_t r = read(fd, (uint8_t *)buf + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        got += r;
    }
    return 0;
}

/* a reply and its data in one system call: the kernel's receiver wakes once, with data
 * to take */
static int send_reply(int fd, const struct nbd_reply *rp, const void *buf, size_t n)
{
    struct iovec v[2] = { { (void *)rp, sizeof(*rp) }, { (void *)buf, n } };
    for (int i = 0; i < 2;) {
        if (!v[i].iov_len) {
            i++;
            continue;
        }
        ssize_t r = writev(fd, v + i, 2 - i);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        for (int k = i; k < 2 && r; k++) {
            size_t t = (size_t)r < v[k].iov_len ? (size_t)r : v[k].iov_len;
            v[k].iov_base = (uint8_t *)v[k].iov_base + t;
            v[k].iov_len -= t;
            r -= t;
        }
    }
    return 0;
}

/* the LPN of the partition's page at OFF (page aligned); NONE past its chunks */
static uint32_t part_lpn(const struct part *p, uint64_t off)
{
    uint64_t c = off >> LW.chunk_bits;
    if (c >= p->nchunks || p->phys[c] == NO_CHUNK)
        return NONE;
    return (uint32_t)(((uint64_t)p->phys[c] * LW.chunk + (off & (LW.chunk - 1))) / G.c->page);
}

/* whole pages, each into the engine: 0, or an errno */
static int yexp_write(struct yexp *e, uint64_t off, const uint8_t *buf, uint32_t len)
{
    uint32_t pg = G.c->page;
    if (off % pg || len % pg)
        return EINVAL;
    for (uint32_t o = 0; o < len; o += pg) {
        uint32_t lpn = part_lpn(e->p, off + o);
        if (lpn == NONE || yw_put(&YW, lpn, buf + o))
            return EIO;
        yst_wr += pg;
    }
    return 0;
}

static uint8_t sbuf[SERVE_BUF] __attribute__((aligned(4096)));

/* What the requests cost, for `bench` (bench_poke), which turns the counting on: a clock
 * read is a system call here. */
static struct {
    int on;
    uint64_t rd_req, rd_bytes, rd_us, wr_req, wr_bytes, wr_us;
    uint32_t rd_max;
} yio;

/* read_part, with SIGTERM and SIGINT left to the serving loop */
static int yexp_read(struct yexp *e, uint64_t off, uint8_t *buf, uint32_t len)
{
    uint64_t t0 = yio.on ? now_us() : 0;
    op_held = 1;
    int r = read_part(e->p, off, buf, len);
    op_held = 0;
    if (r)
        return EIO;
    yst_rd += len;
    if (yio.on) {
        yio.rd_us += now_us() - t0;
        yio.rd_req++;
        yio.rd_bytes += len;
        if (len > yio.rd_max)
            yio.rd_max = len;
    }
    return 0;
}

/* one request: 0, or -1 when the socket is done */
static int yexp_serve_one(struct yexp *e)
{
    uint8_t *buf = sbuf;
    struct nbd_request rq;
    struct nbd_reply rp = { htonl(NBD_REPLY_MAGIC), 0, { 0 } };
    if (read_full(e->sock, &rq, sizeof(rq)) || ntohl(rq.magic) != NBD_REQUEST_MAGIC)
        return -1;
    memcpy(rp.handle, rq.handle, sizeof(rp.handle));
    uint32_t type = ntohl(rq.type) & 0xffff, len = ntohl(rq.len);
    uint64_t from = be64toh(rq.from);
    int inside = len <= e->p->size && from <= e->p->size - len;
    switch (type) {
    case NBD_CMD_READ: {
        int err = !inside ? EIO : 0;
        if (!err && len > sizeof(sbuf) && !(buf = malloc(len)))
            err = ENOMEM;
        if (!err)
            err = yexp_read(e, from, buf, len);
        rp.error = htonl(err);
        int r = send_reply(e->sock, &rp, buf, err ? 0 : len);
        if (buf != sbuf)
            free(buf);
        return r;
    }
    case NBD_CMD_DISC:
        return -1;
    case NBD_CMD_WRITE: {
        int ok = e->rw && len <= sizeof(sbuf) && inside;
        for (uint32_t left = len, at = 0; left;) {     /* refused: the data swallowed */
            uint32_t n = left < sizeof(sbuf) ? left : sizeof(sbuf);
            if (read_full(e->sock, buf + (ok ? at : 0), n))
                return -1;
            left -= n;
            at += n;
        }
        uint64_t t0 = yio.on ? now_us() : 0;
        int err = !ok ? (e->rw ? EINVAL : EPERM) : yexp_write(e, from, buf, len);
        rp.error = htonl(err);
        if (yio.on && !err) {
            yio.wr_us += now_us() - t0;
            yio.wr_req++;
            yio.wr_bytes += len;
        }
        break;
    }
    case NBD_CMD_FLUSH:                         /* every write is on the flash before its reply */
        if (!e->rw)
            rp.error = htonl(EPERM);
        break;
    default:
        rp.error = htonl(EINVAL);
    }
    return send_reply(e->sock, &rp, NULL, 0);
}

/* `echo "OFF LEN" > bench` in the working directory (/run/k48nand), at the next quiet
 * second: the requests counted since the last time, then, when LEN is not 0, LEN MiB at
 * OFF MiB of the first partition read with no kernel in between, 1 MiB at a time, into
 * bench.out.  Reads only; the device waits meanwhile, hence BENCH_MAX. */
#define BENCH_MAX       64

static void bench_poke(struct yexp *e)
{
    char b[32] = { 0 };
    int fd = open("bench", O_RDONLY);
    if (fd < 0)
        return;
    ssize_t r = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (r <= 0)
        return;                                 /* made, not written yet */
    unlink("bench");
    unsigned off = 0, len = 0, zero = 0, done = 0;
    uint64_t us = 0;
    int bad = sscanf(b, "%u %u", &off, &len) != 2 || len > BENCH_MAX || ((uint64_t)off + len) << 20 > e->p->size;
    FILE *f = fopen("bench.tmp", "w");
    if (!f)
        return;
    fprintf(f, "served: %llu reads, %llu KiB (largest %u KiB), %llu us in the driver; %llu writes, %llu KiB, %llu us\n",
            (unsigned long long)yio.rd_req, (unsigned long long)(yio.rd_bytes >> 10), yio.rd_max >> 10,
            (unsigned long long)yio.rd_us, (unsigned long long)yio.wr_req, (unsigned long long)(yio.wr_bytes >> 10),
            (unsigned long long)yio.wr_us);
    for (; !bad && done < len && !ystop; done++) {
        uint64_t at = ((uint64_t)off + done) * sizeof(sbuf), t0;
        for (uint32_t o = 0; o < sizeof(sbuf); o += G.c->page)
            zero += part_vpn(e->p, at + o) == NONE;
        t0 = now_us();
        if (read_part(e->p, at, sbuf, sizeof(sbuf)))
            bad = 1;
        us += now_us() - t0;
        op_boundary();
    }
    if (bad)
        fprintf(f, "driver: refused or failed\n");
    else if (done)
        fprintf(f, "driver: %u MiB at %u MiB in %llu us, %llu KiB/s; %u pages never written (not read)\n", done, off,
                (unsigned long long)us, (unsigned long long)done * 1024000000ull / (us ? us : 1), zero);
    fclose(f);
    rename("bench.tmp", "bench.out");
    memset(&yio, 0, sizeof(yio));
    yio.on = 1;
}
#endif

#ifndef K48YAFTL_SIM
static int yexp_attach(struct yexp *e, int idx)
{
    int sv[2];
    uint32_t pg = G.c->page;
    snprintf(e->dev, sizeof(e->dev), "/dev/nbd%d", idx);
    /* read-only: the ioctls need no more, and a writer would keep the kernel
     * (without BLK_DEV_WRITE_MOUNTED) from mounting the device */
    e->nbd = open(e->dev, O_RDONLY);
    if (e->nbd < 0)
        return perror(e->dev), -1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
        return perror("socketpair"), -1;
    ioctl(e->nbd, NBD_CLEAR_SOCK);
    unsigned long flags = NBD_FLAG_HAS_FLAGS | (e->rw ? NBD_FLAG_SEND_FLUSH : NBD_FLAG_READ_ONLY);
    if (ioctl(e->nbd, NBD_SET_BLKSIZE, (unsigned long)pg) ||
        ioctl(e->nbd, NBD_SET_SIZE_BLOCKS, (unsigned long)(e->p->size / pg)) ||
        ioctl(e->nbd, NBD_SET_FLAGS, flags) || ioctl(e->nbd, NBD_SET_SOCK, sv[0]))
        return perror("nbd ioctl"), -1;
    e->child = fork();
    if (e->child < 0)
        return perror("fork"), -1;
    if (e->child == 0) {
        /* only its device: an inherited server end of another export's socket would keep
         * that socket open after the server closed it, and that export's NBD_DO_IT (and the
         * server's waitpid) would never return */
        for (int fd = 3; fd < 1024; fd++)
            if (fd != e->nbd)
                close(fd);
        ioctl(e->nbd, NBD_DO_IT);
        ioctl(e->nbd, NBD_CLEAR_QUE);
        ioctl(e->nbd, NBD_CLEAR_SOCK);
        _exit(0);
    }
    close(sv[0]);
    e->sock = sv[1];
    fprintf(stderr, "k48yaftl: %s = %s, %llu MB, %s\n", e->dev, e->p->name, (unsigned long long)(e->p->size >> 20),
            e->rw ? "read-write" : "read-only");
    return 0;
}

/* requests no bigger than the server's buffer: no allocation while the kernel waits on a
 * page-in (the device may hold the root file system) */
static void yexp_cap(int idx)
{
    char path[64];
    snprintf(path, sizeof(path), "/sys/block/nbd%d/queue/max_sectors_kb", idx);
    FILE *f = fopen(path, "w");
    if (f) {
        fprintf(f, "%d\n", SERVE_BUF >> 10);
        fclose(f);
    }
}

/* `echo N > /run/ios/gc`: N victims given back now, however many are free.  Through a
 * descriptor of /run/ios taken at the start, which stays valid when the server outlives
 * a switch_root. */
static int gc_dirfd = -1;

static void gc_poke(struct yw *y)
{
    char b[16] = { 0 };
    if (!y->gc || gc_dirfd < 0)
        return;
    int fd = openat(gc_dirfd, "gc", O_RDONLY);
    if (fd < 0)
        return;
    ssize_t r = read(fd, b, sizeof(b) - 1);
    close(fd);
    unlinkat(gc_dirfd, "gc", 0);
    int n = r > 0 ? atoi(b) : 0;
    if (n <= 0 || n > 64)
        return;
    uint64_t v0 = gst.victims, m0 = gst.moved;
    yw_gc_run(y, (uint32_t)n, NSB);
    fprintf(stderr, "k48yaftl: GC asked for %d: %llu superblock(s) given back, %llu pages moved; %u free\n", n,
            (unsigned long long)(gst.victims - v0), (unsigned long long)(gst.moved - m0), y->nfree);
}

/* every map block of the partition's LPNs made now: no allocation on the write path */
static int map_prealloc(const struct part *p)
{
    uint32_t per = (uint32_t)(LW.chunk / G.c->page);
    for (uint32_t c = 0; c < p->nchunks; c++) {
        if (p->phys[c] == NO_CHUNK)
            continue;
        uint32_t l0 = p->phys[c] * per;
        for (uint32_t l = l0; l < l0 + per && l < NLPN; l += MB_LPNS) {
            if (map_fault)
                l2v_get(l);
            if (map_fault_bad)
                return fprintf(stderr, "k48yaftl: the map from iOS's index is not whole\n"), -1;
            if (l2v[l >> MB_SHIFT])
                continue;
            uint32_t *q = map_chunk_alloc();
            if (!q)
                return fprintf(stderr, "k48yaftl: out of memory for the map\n"), -1;
            memset(q, 0xff, MB_LPNS * 4);
            l2v[l >> MB_SHIFT] = q;
            nmapblocks++;
        }
    }
    return 0;
}

static int cmd_serve(char **argv, int argc)
{
    static struct yexp ex[YEXP_MAX];
    int nex = 0, want_rw = 0, carry = 0;
    if (argc > 0 && !strcmp(argv[0], "--carry"))
        carry = 1, argv++, argc--;
    if (argc < 1 || argc > YEXP_MAX)
        return fprintf(stderr, "usage: k48yaftl serve [--carry] PART[:rw|:ro] ... (1 to %d)\n", YEXP_MAX), 1;
    if (yopen(0) || ((!carry || carry_map()) && build_map(1)) || lv_read())
        return 1;
    for (int i = 0; i < argc; i++) {
        char name[48];
        snprintf(name, sizeof(name), "%s", argv[i]);
        char *colon = strchr(name, ':');
        int rw = colon && !strcmp(colon, ":rw");
        if (colon && !rw && strcmp(colon, ":ro"))
            return fprintf(stderr, "k48yaftl: %s: the mode is :rw or :ro\n", argv[i]), 1;
        if (colon)
            *colon = 0;
        struct part *p = part_by_name(name);
        if (!p)
            return fprintf(stderr, "k48yaftl: no LwVM partition %s\n", name), 1;
        if (rw && strcmp(name, "Linux") && strcmp(name, "Nerves"))
            return fprintf(stderr, "k48yaftl: %s is iOS's: read-only only (:ro)\n", name), 1;
        for (int k = 0; k < nex; k++)
            if (ex[k].p == p)
                return fprintf(stderr, "k48yaftl: %s named twice\n", name), 1;
        memset(&ex[nex], 0, sizeof(ex[nex]));
        ex[nex].p = p;
        ex[nex].rw = rw;
        ex[nex].sock = -1;
        nex++;
        want_rw |= rw;
    }
    if (want_rw) {
        /* new data only into Linux's chunks, each below the disk's end */
        int fits = 1;
        for (int i = 0; i < nex; i++)
            for (uint32_t c = 0; ex[i].rw && c < ex[i].p->nchunks; c++) {
                uint16_t ph = ex[i].p->phys[c];
                if (ph == NO_CHUNK)
                    continue;
                if (ph >= 1024 || ((uint64_t)(ph + 1) << LW.chunk_bits) / G.c->page > lpn_limit)
                    fits = 0;
                else
                    wchunk[ph] = 1;
            }
        int ok = fits && !write_check(&YW) && !gc_setup(&YW);
        for (int i = 0; i < nex && ok; i++)
            if (ex[i].rw && map_prealloc(ex[i].p))
                ok = 0;
        if (!ok) {
            fprintf(stderr, "k48yaftl: %s: every partition read-only this time\n",
                    fits ? "iOS's FTL state is not as known" : "Linux reaches past the disk's last LPN");
            memset(wchunk, 0, sizeof(wchunk));
            YW.gc = 0;
            for (int i = 0; i < nex; i++)
                ex[i].rw = 0;
            want_rw = 0;
        }
        if (want_rw && carry)
            carry_start(&YW.C);
    }
    if (want_rw)
        gc_dirfd = open("/run/ios", O_RDONLY | O_DIRECTORY);
    /* a block device's server: its pages stay in RAM, its allocations never wait on I/O
     * (PR_SET_IO_FLUSHER, Linux 5.6) */
    if (mlockall(MCL_CURRENT | MCL_FUTURE))
        perror("k48yaftl: mlockall");
#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER 57
#endif
    if (prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0))
        perror("k48yaftl: PR_SET_IO_FLUSHER");
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    int r = 0, n_up = 0;
    for (; n_up < nex; n_up++) {
        yexp_cap(n_up);
        if (yexp_attach(&ex[n_up], n_up)) {
            r = 1;
            break;
        }
    }
    struct pollfd pf[YEXP_MAX];
    while (!r && !ystop) {
        for (int i = 0; i < nex; i++)
            pf[i] = (struct pollfd){ ex[i].sock, POLLIN, 0 };
        int nr = poll(pf, nex, 1000);
        op_boundary();                          /* a held SIGTERM / SIGINT acts here */
        if (nr < 0 || ystop)
            continue;
        if (nr == 0 && want_rw)
            gc_poke(&YW);
        if (nr == 0)
            bench_poke(&ex[0]);
        int alive = 0;
        for (int i = 0; i < nex; i++) {
            if (pf[i].revents && ex[i].sock >= 0 && yexp_serve_one(&ex[i])) {
                close(ex[i].sock);
                ex[i].sock = -1;
            }
            alive += ex[i].sock >= 0;
        }
        if (!alive)
            break;
    }
    for (int i = 0; i < n_up; i++) {            /* every device down first, then wait */
        ioctl(ex[i].nbd, NBD_DISCONNECT);
        if (ex[i].sock >= 0)
            close(ex[i].sock);
    }
    for (int i = 0; i < n_up; i++)
        if (ex[i].child > 0)
            waitpid(ex[i].child, NULL, 0);
    if (want_rw) {
        yw_close(&YW);
        if (CY.on && YW.sbs && !YW.open)
            carry_off("the session ended on a full user block");
        if (CY.on)
            carry_commit(YW.sbs ? YW.sb : CY.lub, YW.sbs ? YW.off : CY.lused, YW.sbs ? YW.toc : CY.X.utoc, YW.base);
    }
    fprintf(stderr, "k48yaftl: %llu MB read, %llu MB written: %llu pages in %llu superblock(s), %llu failure(s); "
            "%s\n", (unsigned long long)(yst_rd >> 20), (unsigned long long)(yst_wr >> 20),
            (unsigned long long)YW.pages, (unsigned long long)YW.sbs, (unsigned long long)YW.failed,
            YW.marked && !YW.C.marked ? "iOS's next boot restores its map" : "iOS's context untouched");
    if (YW.gc)
        fprintf(stderr, "k48yaftl: GC: %llu run(s), %llu superblock(s) given back (%llu pages moved), %llu left "
                "alone; %u free superblocks at the end\n", (unsigned long long)gst.runs,
                (unsigned long long)gst.victims, (unsigned long long)gst.moved, (unsigned long long)gst.failed,
                YW.nfree);
    /* `restart` in the working directory (the NAND tools' one, in RAM): the system shuts
     * down to power off, which on this iPad goes through iOS, and the server, locked in
     * memory, is the last process that may run once no disk answers */
    if (!access("restart", F_OK)) {
        fprintf(stderr, "k48yaftl: restarting, as asked\n");
        sync();
        reboot(RB_AUTOBOOT);
    }
    return r;
}
#endif

/* ---- selftest (no hardware) ------------------------------------------------------------- */

/* an LwVM table shaped as this iPad's: System from 0x6000 (67 chunks), Data up to
 * 0x6000 + (n - 8) chunks (884), free chunks 0xF111, past the media 0xF3FF */
static void lwvm_example(uint8_t *h, uint64_t media)
{
    static const char *const names[2] = { "System", "Data" };
    static const uint64_t be[2][2] = { { 0x6000, 0x425ca000 }, { 0x425ca000, 0x3b6006000ull } };
    memset(h, 0, 0x1000);
    memcpy(h, LWVM_MAGIC[0], 16);
    for (int i = 0; i < 16; i++)
        h[16 + i] = 0x40 + i;
    memcpy(h + 0x20, &media, 8);
    h[0x28] = 2;
    unsigned c = 1;
    for (int p = 0; p < 2; p++) {
        uint8_t *r = h + 0x200 + p * 0x80;
        memset(r, 0x11 + p, 16);
        memset(r + 16, 0x21 + p, 16);
        memcpy(r + 0x20, &be[p][0], 8);
        memcpy(r + 0x28, &be[p][1], 8);
        for (int k = 0; names[p][k]; k++)
            r[0x38 + 2 * k] = names[p][k];
        uint64_t need = (be[p][1] - 1 - be[p][0] + (1ull << 24)) >> 24;
        for (uint64_t L = 0; L < need; L++, c++) {
            h[0x800 + 2 * c] = L & 0xff;
            h[0x801 + 2 * c] = (uint8_t)(p << 4 | L >> 8);
        }
    }
    h[0x800] = 0x00, h[0x801] = 0xf0;
    for (unsigned k = c; k < 1024; k++) {
        uint16_t v = k < (media >> 24) ? 0xf111 : 0xf3ff;
        memcpy(h + 0x800 + 2 * k, &v, 2);
    }
    memset(h + 0x2c, 0, 4);
    uint32_t crc = crc32_ieee(0, h, 0x1000);
    memcpy(h + 0x2c, &crc, 4);
}

static void lwvm_recrc(uint8_t *h)
{
    memset(h + 0x2c, 0, 4);
    uint32_t crc = crc32_ieee(0, h, 0x1000);
    memcpy(h + 0x2c, &crc, 4);
}

static int cmd_selftest_y(void)
{
    static struct chip ipad1 = { { 0x2c, 0x68, 0x04, 0x46 }, 0x1000, 0x100, 0x1000, 0x0e0, 0x0c, 7, 1 };
    static uint8_t plain[MAX_BTOC * MAX_PAGE], enc[MAX_PAGE], dec[MAX_BTOC * MAX_PAGE], h[0x1000], h2[0x1000];
    static uint32_t lpns[2048];
    int bad = cmd_selftest_w();
    G.c = &ipad1;

    unsigned a = ctx_set_pages(2048, 4096, 1952), b = ctx_set_pages(2048, 8192, 1952);
    printf("context set pages: iPad 1 %u (measured 16), K93 %u (measured 10)\n", a, b);
    bad |= a != 16 || b != 10;
    uint32_t dk = disk_lpns(1952, 2047, 8192, 2048), di = disk_lpns(1952, 2046, 4096, 2048);
    printf("YAFTL disk: K93 %u LPNs (k93yaftl: 3933468), iPad 1 %u LPNs = %llu bytes\n", dk, di,
           (unsigned long long)di * 4096);
    bad |= dk != 3933468;

    /* the BTOC: 2046 entries over two 4 KiB pages, each under its own row */
    PPSB = 2048;
    NBTOC = btoc_pages(PPSB, 4096);
    for (unsigned i = 0; i < NUSER; i++)
        lpns[i] = 0x100000 + i * 7;
    btoc_encode(lpns, NUSER, plain);
    uint32_t row0 = 0x123400, row1 = 0x123500;
    for (unsigned i = 0; i < NBTOC; i++) {
        aese_cbc(EK_META, i ? row1 : row0, plain + i * 4096, enc, 4096);
        aesf_cbc(DK_META, i ? row1 : row0, enc, dec + i * 4096, 4096);
    }
    int ok = NBTOC == 2 && !memcmp(plain, dec, 2 * 4096) && le32(dec + 4 * 1023) == lpns[1023] &&
             le32(dec + 4096) == lpns[1024] && le32(dec + 4 * 2045) == lpns[2045] && le32(dec + 4 * 2046) == NONE &&
             le32(dec + 4 * 2047) == NONE;
    printf("BTOC: %u pages, 2046 LPNs + FF, entry 1024 first in page 1, each page's own IV: %s\n", NBTOC,
           ok ? "round trip ok" : "WRONG");
    bad |= !ok;
    {
        uint8_t ref[4096];
        aes_cbc_encrypt_p(KEY_USER, 0x1234, iv_poly, plain, ref, 4096);
        aese_cbc(EK_USER, 0x1234, plain, enc, 4096);
        printf("USER-key encryption, tables vs byte-wise: %s\n", memcmp(ref, enc, 4096) ? "DIFFER" : "same");
        bad |= memcmp(ref, enc, 4096) != 0;
    }
    uint8_t mm[12];
    marker_meta(mm, 0x74e57);
    printf("marker: set page %u, metadata lpn %08x usn %08x b8 %02x type %02x (iOS's at sb 4 page 33: 0 00074e58 "
           "00 20)\n", marker_source(), le32(mm), le32(mm + 4), mm[8], mm[9]);
    bad |= le32(mm + 4) != 0x74e58 || mm[9] != 0x20 || le32(mm) || mm[8] || marker_source() != 3;

    /* LwVM: an iPad 1-shaped table passes with 4 KiB blocks, not with 8 KiB ones; broken ones fail */
    uint64_t media = (uint64_t)di * 4096;
    lwvm_example(h, media);
    const char *w4 = lwvm_check(h, media, 4096), *w8 = lwvm_check(h, media, 8192);
    struct lwvm L;
    int parsed = !lwvm_parse(h, &L) && L.n == 2 && L.crc_ok && L.chunk == 16u << 20 && L.parts[0].nchunks == 67 &&
                 L.parts[1].nchunks == 884;
    printf("LwVM example (System 0x6000, Data to 0x3b6006000): 4 KiB blocks %s, 8 KiB %s; parsed %s\n",
           w4 ? w4 : "passes", w8 ? "refused" : "PASSES", parsed ? "as the iPad's (67 + 884 chunks)" : "WRONG");
    bad |= w4 != NULL || w8 == NULL || !parsed;
    struct { const char *what; int off; uint8_t v; } breaks[] = {
        { "chunk 0 not 0xF000", 0x801, 0x00 },
        { "a System chunk lost", 0x802, 0x7f },
        { "Data past the end", 0x200 + 0x80 + 0x29, 0x70 },
        { "a third partition record", 0x300, 0x01 },
    };
    for (size_t i = 0; i < sizeof(breaks) / sizeof(breaks[0]); i++) {
        memcpy(h2, h, sizeof(h2));
        h2[breaks[i].off] = breaks[i].v;
        lwvm_recrc(h2);
        const char *why = lwvm_check(h2, media, 4096);
        printf("LwVM, %s: %s\n", breaks[i].what, why ? why : "PASSES");
        bad |= why == NULL;
    }
    memcpy(h2, h, sizeof(h2));
    h2[0x300 - 1] ^= 1;
    bad |= lwvm_check(h2, media, 4096) == NULL;         /* CRC */
    printf("%s\n", bad ? "SELFTEST FAILED" : "k48yaftl selftest ok");
    return bad;
}

static void usage_y(void)
{
    fprintf(stderr, "usage: k48yaftl selftest | lwvm-check FILE [BLOCK] | ctl | inspect [SB...] |\n"
            "                pages SB [FROM [N [BYTES]]] | write-test START SEED [--dry] [--sb N] |\n"
            "                check START SEED | write-lpns START FILE [--expect OLD] [--dry] |\n"
            "                lwvm-apply NEW OLD [--dry] | serve [--carry] PART[:rw|:ro] ...\n"
            "       serve: /dev/nbd0.. for LwVM partitions (System, Data, Linux, Nerves); :rw for Linux and Nerves only\n");
}

#ifndef K48YAFTL_SIM                    /* the host tests bring their own */
int main(int argc, char **argv)
{
    if (argc < 2) {
        usage_y();
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    whiten_init();
    aes_init();
    aesf_init();
    enc_init();
    if (aesf_check())
        return 1;
    trace = 0;
    const char *c = argv[1];
    argc -= 2;
    argv += 2;
    if (!strcmp(c, "selftest"))
        return cmd_selftest_y();
    if (!strcmp(c, "lwvm-check") && argc >= 1) {
        static uint8_t h[0x1000];
        FILE *f = fopen(argv[0], "rb");
        if (!f || fread(h, 1, sizeof h, f) != sizeof h)
            return fprintf(stderr, "k48yaftl: %s: shorter than a 4 KiB table\n", argv[0]), 1;
        fclose(f);
        const char *why = lwvm_check(h, le64(h + 0x20), argc > 1 ? strtoul(argv[1], NULL, 0) : 4096);
        printf("%s: %s\n", argv[0], why ? why : "passes the check");
        return why != NULL;
    }
    static const char *const CMDS[] = { "ctl", "inspect", "pages", "write-test", "check", "write-lpns",
                                        "lwvm-apply", "serve" };
    int known = 0;
    for (size_t k = 0; k < sizeof(CMDS) / sizeof(CMDS[0]); k++)
        known |= !strcmp(c, CMDS[k]);
    if (!known) {
        usage_y();
        return 1;
    }
    open_hw();
    if (!strcmp(c, "ctl"))
        return cmd_ctl();
    if (!strcmp(c, "inspect"))
        return cmd_inspect(argv, argc);
    if (!strcmp(c, "pages"))
        return cmd_pages(argv, argc);
    if (!strcmp(c, "write-test"))
        return cmd_write_test(argv, argc);
    if (!strcmp(c, "check"))
        return cmd_ycheck(argv, argc);
    if (!strcmp(c, "write-lpns"))
        return cmd_write_lpns(argv, argc);
    if (!strcmp(c, "serve"))
        return cmd_serve(argv, argc);
    return cmd_lwvm_apply(argv, argc);
}
#endif
