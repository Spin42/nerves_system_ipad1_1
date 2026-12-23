// SPDX-License-Identifier: GPL-2.0-only
/*
 * k48ctx.c -- iOS 5.1.1's YAFTL context set on the iPad 1 (16 pages; docs/NAND-QUICKMOUNT.md),
 * read into a structure and written back out as iOS writes it.  Included by k48yaftl.c after
 * ctl_find.
 *
 * Page by page: 0 the header, 1-2 the latest user block's TOC, 3-4 the latest index block's
 * TOC, 5 statistics, 6-9 tocArray (the VPN of each index page), 10 block statuses (u8), 11
 * read counts (u16), 12-13 erase counts (u32), 14 valid index pages (u16), 15 valid data
 * pages (u16).  iOS fills each page from one buffer it never clears, so past the end of an
 * array a page holds what the page before it held there; cx_encode does the same.  Pages 0
 * and 5 are carried whole: only the header fields this tool changes are rewritten.
 */

#define CX_PAGES        16
#define CX_TOCN         3904            /* tocArrayLength */
#define CX_TOCPP        2048            /* entries in a block's TOC (2 pages of 1024) */
#define CX_MAXSB        2048

/* the header's fields (u32 unless marked) */
#define CXH_LUSER       0x0c            /* latest user block */
#define CXH_USN         0x10            /* maxIndexUsn, = the set's usn; again at 0x18 */
#define CXH_LINDEX      0x14            /* latest index block */
#define CXH_USN2        0x18
#define CXH_LUSED       0x66            /* u16: pages written in the latest user block */
#define CXH_IUSED       0x68            /* u16: pages written in the latest index block */

/* block statuses as a set stores them */
#define CXS_DATA        0x01
#define CXS_CTRL        0x02
#define CXS_GC          0x04            /* the latest user block */
#define CXS_CTRL_SEL    0x10
#define CXS_IGC         0x20            /* the latest index block */
#define CXS_INDEX       0x40
#define CXS_FREE        0xff

struct cx {
    uint32_t sb, slot, W;               /* where it was read, and its usn */
    uint8_t hdr[MAX_PAGE], stats[MAX_PAGE];
    uint32_t utoc[CX_TOCPP], itoc[CX_TOCPP], tarr[CX_TOCN], ec[CX_MAXSB];
    uint16_t rc[CX_MAXSB], vi[CX_MAXSB], vd[CX_MAXSB];
    uint8_t st[CX_MAXSB];
};

static uint16_t cx_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

static void cx_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void cx_put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* the 16 plaintext pages into X; 0, or -1 when a page is not a set page of usn W */
static int cx_decode(struct cx *X, uint8_t pg[CX_PAGES][MAX_PAGE])
{
    unsigned n = NSB;
    if (n > CX_MAXSB || G.c->page != 4096)
        return -1;
    memcpy(X->hdr, pg[0], G.c->page);
    memcpy(X->stats, pg[5], G.c->page);
    for (unsigned i = 0; i < CX_TOCPP; i++) {
        X->utoc[i] = le32(pg[1 + i / 1024] + 4 * (i % 1024));
        X->itoc[i] = le32(pg[3 + i / 1024] + 4 * (i % 1024));
    }
    for (unsigned k = 0; k < CX_TOCN; k++)
        X->tarr[k] = le32(pg[6 + k / 1024] + 4 * (k % 1024));
    for (unsigned b = 0; b < n; b++) {
        X->st[b] = pg[10][b];
        X->rc[b] = cx_le16(pg[11] + 2 * b);
        X->ec[b] = le32(pg[12 + b / 1024] + 4 * (b % 1024));
        X->vi[b] = cx_le16(pg[14] + 2 * b);
        X->vd[b] = cx_le16(pg[15] + 2 * b);
    }
    return 0;
}

/* X as iOS writes the set, into 16 plaintext pages */
static void cx_encode(const struct cx *X, uint8_t pg[CX_PAGES][MAX_PAGE])
{
    unsigned n = NSB, P = G.c->page;
    memcpy(pg[0], X->hdr, P);
    for (unsigned i = 0; i < CX_TOCPP; i++) {
        cx_put32(pg[1 + i / 1024] + 4 * (i % 1024), X->utoc[i]);
        cx_put32(pg[3 + i / 1024] + 4 * (i % 1024), X->itoc[i]);
    }
    memcpy(pg[5], X->stats, P);
    for (unsigned p = 6; p < CX_PAGES; p++)
        memcpy(pg[p], pg[p - 1], P);            /* the buffer iOS does not clear */
    for (unsigned k = 0; k < CX_TOCN; k++) {
        if (k % 1024 == 0 && k)
            memcpy(pg[6 + k / 1024], pg[5 + k / 1024], P);
        cx_put32(pg[6 + k / 1024] + 4 * (k % 1024), X->tarr[k]);
    }
    memcpy(pg[10], pg[9], P);
    for (unsigned b = 0; b < n; b++)
        pg[10][b] = X->st[b];
    memcpy(pg[11], pg[10], P);
    for (unsigned b = 0; b < n; b++)
        cx_put16(pg[11] + 2 * b, X->rc[b]);
    memcpy(pg[12], pg[11], P);
    for (unsigned b = 0; b < n && b < 1024; b++)
        cx_put32(pg[12] + 4 * b, X->ec[b]);
    memcpy(pg[13], pg[12], P);
    for (unsigned b = 1024; b < n; b++)
        cx_put32(pg[13] + 4 * (b - 1024), X->ec[b]);
    memcpy(pg[14], pg[13], P);
    for (unsigned b = 0; b < n; b++)
        cx_put16(pg[14] + 2 * b, X->vi[b]);
    memcpy(pg[15], pg[14], P);
    for (unsigned b = 0; b < n; b++)
        cx_put16(pg[15] + 2 * b, X->vd[b]);
}

/* the set at SLOT of control superblock SB, decrypted, into PG and X; 0, or -1 when any of
 * its pages does not read as a set page {0, W, 0, 0x20} */
static int cx_load(uint32_t sb, uint32_t slot, struct cx *X, uint8_t pg[CX_PAGES][MAX_PAGE])
{
    uint8_t m[META_BYTES], want[12];
    for (unsigned i = 0; i < CX_PAGES; i++) {
        if (ctx_plain(sb, slot + i, pg[i], m) != 1)
            return -1;
        if (!i)
            X->W = le32(m + 4);
        put_meta(want, 0, X->W, 0, T_CTX);
        if (memcmp(m, want, META_BYTES))
            return -1;
    }
    X->sb = sb;
    X->slot = slot;
    return cx_decode(X, pg);
}

/* 0 when X encodes back to PG byte for byte; else the first differing page + 1, its offset
 * in *at */
static int cx_roundtrip(const struct cx *X, uint8_t pg[CX_PAGES][MAX_PAGE], unsigned *at)
{
    static uint8_t out[CX_PAGES][MAX_PAGE];
    cx_encode(X, out);
    for (unsigned p = 0; p < CX_PAGES; p++)
        for (unsigned o = 0; o < G.c->page; o++)
            if (out[p][o] != pg[p][o]) {
                *at = o;
                return (int)p + 1;
            }
    return 0;
}
