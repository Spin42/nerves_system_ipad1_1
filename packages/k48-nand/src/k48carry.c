// SPDX-License-Identifier: GPL-2.0-only
/*
 * k48carry.c -- carry mode: Linux carries iOS's YAFTL context set forward, so that iOS's
 * next mount is a quick one (docs/NAND-QUICKMOUNT.md).  Included by k48yaftl.c after
 * k48ctx.c.
 *
 * When the newest set describes the flash exactly (ctl_find's ctx_after found nothing iOS
 * changed after it), Linux keeps it current as iOS's FTL would: new pages go on in iOS's
 * open user block, each moving one valid page from the block holding the LPN's old copy
 * (by iOS's index, not the restore view: they differ on trimmed LPNs) to the new one; the
 * GC's victims leave with no valid page and become FREE, their erase count one higher; at
 * the end the index pages Linux changed go on in iOS's open index block, and a new set,
 * page 15 last, into the next slot.  Anything unexpected stops it (carry_off): no set is
 * written, and iOS's next mount restores its map from the flash, as without carry mode
 * (the marker after iOS's set is in place before Linux's first program).
 */

#define CY_MAXDIRTY     1024            /* index pages held in RAM: 4 MiB */

static struct {
    int on;
    struct cx X;                        /* the set, kept current */
    uint32_t total;                     /* totalPages */
    uint32_t next;                      /* where the next set goes */
    uint32_t lub, lused;                /* iOS's open user block when the set was written */
    uint32_t cur;                       /* the open user block now */
    uint16_t *slot;                     /* per index page: its copy in dirty + 1, 0 none */
    uint32_t (*dirty)[1024];
    uint32_t *dirty_k;
    unsigned ndirty;
    uint64_t moved;
} CY;

/* the map was made from the index of the set of this usn (carry_map); 0: from the flash */
static uint32_t map_ctx_W;

static void carry_off(const char *why)
{
    if (CY.on)
        fprintf(stderr, "k48yaftl: carry mode off: %s; iOS's next mount restores its map\n", why);
    CY.on = 0;
}

static int cx_status_ok(uint8_t st)
{
    static const uint8_t allowed[] = { CXS_DATA, CXS_CTRL, CXS_GC, CXS_CTRL_SEL, CXS_IGC, CXS_INDEX, CXS_FREE };
    for (unsigned i = 0; i < sizeof(allowed); i++)
        if (st == allowed[i])
            return 1;
    return 0;
}

/* the header's block counts (+0x1c available, +0x20 index available, +0x24 data
 * allocated, +0x28 index allocated) from the statuses, as iOS's mount recomputes them */
static void cx_counts(const struct cx *X, uint32_t c[4])
{
    uint32_t nfree = 0, nd = 0, ni = 0, nI = le32(X->hdr + 4);
    for (uint32_t b = 0; b < NSB; b++) {
        nfree += X->st[b] == CXS_FREE;
        nd += X->st[b] == CXS_DATA || X->st[b] == CXS_GC;
        ni += X->st[b] == CXS_INDEX || X->st[b] == CXS_IGC;
    }
    c[1] = ni < nI ? nI - ni : 0;
    c[0] = nfree > c[1] ? nfree - c[1] : 0;
    c[2] = nd;
    c[3] = ni;
}

/* pages FROM..PPSB-1 of SB all read erased */
static int carry_tail_erased(uint32_t sb, uint32_t from)
{
    uint8_t m[META_BYTES];
    for (uint32_t off = from; off < PPSB; off++)
        if (yv_read(sb * PPSB + off, ybuf, m, NULL) != 2)
            return 0;
    return 1;
}

/* every bank's block of SB armed for programs: only after its tail was read erased */
static void carry_allow(uint32_t sb)
{
    for (uint32_t b = 0; b < TB; b++)
        yv_allow(sb * PPSB + b);
}

static int carry_skip(const char *why)
{
    printf("carry mode: not taken: %s\n", why);
    return -1;
}

/* carry mode on from the newest set C, or -1 and why */
static int carry_start(const struct ctl *C)
{
    static uint8_t pg[CX_PAGES][MAX_PAGE];
    struct cx *X = &CY.X;
    uint32_t c[4];
    unsigned at, nfree = 0;
    memset(&CY, 0, sizeof(CY));
    if (C->changed)
        return carry_skip(C->changed < 0 ? "what iOS changed after its set is not known"
                                         : "iOS changed the flash after its set");
    if (cx_load(C->sb, C->set_off, X, pg) || X->W != C->W)
        return carry_skip("the newest set does not load");
    if (cx_roundtrip(X, pg, &at))
        return carry_skip("the newest set does not encode back byte for byte");
    /* totalPages: the user pages less the index blocks' (disk_lpns before its 99 %) */
    uint64_t user = (uint64_t)(NSB - 8) * NUSER;
    CY.total = le32(X->hdr + 8);
    if (CY.total != user - (uint64_t)PPSB * 3 * ceil_div(user, NUSER * (G.c->page / 4)) || CY.total < lpn_limit)
        return carry_skip("the set's totalPages is not the one this tool computes");
    cx_counts(X, c);
    if (c[0] != le32(X->hdr + 0x1c) || c[1] != le32(X->hdr + 0x20) || c[2] != le32(X->hdr + 0x24) ||
        c[3] != le32(X->hdr + 0x28))
        return carry_skip("the set's block counts are not what its statuses give");
    for (uint32_t b = 0; b < NSB; b++) {
        if (!cx_status_ok(X->st[b]))
            return carry_skip("a block status outside iOS's set");
        if (X->st[b] != CXS_FREE)
            continue;
        nfree++;
        if (X->vd[b] || X->vi[b] || !sbinfo || sbinfo[b].st != 2)
            return carry_skip("a FREE block with valid pages, or not erased");
    }
    CY.lub = CY.cur = le32(X->hdr + CXH_LUSER);
    CY.lused = cx_le16(X->hdr + CXH_LUSED);
    uint32_t lib = le32(X->hdr + CXH_LINDEX), iused = cx_le16(X->hdr + CXH_IUSED);
    if (CY.lub >= NSB || X->st[CY.lub] != CXS_GC || CY.lused >= NUSER || lib >= NSB || X->st[lib] != CXS_IGC ||
        iused >= NUSER)
        return carry_skip("the set's open blocks are not as known");
    if (!carry_tail_erased(CY.lub, CY.lused))  /* the first write goes there; the index block */
        return carry_skip("the open user block's tail is not erased");  /* and the slot: at the commit */
    /* a restore ranks superblocks by their first page's usn: were another newer than the open
     * one, what is written there would lose to older copies after a power cut */
    for (uint32_t b = 0; b < NSB; b++)
        if (!is_ctrl(b) && b != CY.lub && sbinfo[b].st == 1 && IS_USER(sbinfo[b].type) && sbinfo[b].usn != NONE &&
            sbinfo[CY.lub].st == 1 && sbinfo[b].usn > sbinfo[CY.lub].usn) {
            if (yw_interleave)
                return carry_skip("the open user block is not the newest user superblock");
            fprintf(stderr, "k48yaftl: WARNING: superblock %u (usn %08x) is newer than iOS's open one %u (%08x): "
                    "a power cut in this session could bring older copies back\n", b, sbinfo[b].usn, CY.lub,
                    sbinfo[CY.lub].usn);
            break;
        }
    CY.next = C->set_off + CTXN + 1;
    if (CY.next + CTXN + 1 > PPSB || C->next > CY.next)
        return carry_skip("no slot for the next set in the control superblock");
    CY.slot = calloc(CX_TOCN, sizeof(*CY.slot));
    CY.dirty = malloc(CY_MAXDIRTY * sizeof(*CY.dirty));
    CY.dirty_k = malloc(CY_MAXDIRTY * sizeof(*CY.dirty_k));
    if (!CY.slot || !CY.dirty || !CY.dirty_k)
        return carry_skip("no memory");
    CY.on = 1;
    printf("carry mode: iOS's set W %08x carried forward; user block %u from page %u, index block %u from page "
           "%u, %u FREE; the next set at superblock %u page %u\n", X->W, CY.lub, CY.lused, lib, iused, nfree, C->sb,
           CY.next);
    return 0;
}

/* index page K as iOS's index has it now, in RAM (the first time, read through tocArray) */
static uint32_t *carry_index(uint32_t k)
{
    static uint8_t dec[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t m[META_BYTES];
    uint32_t row;
    if (k >= CX_TOCN)
        return NULL;
    if (CY.slot[k])
        return CY.dirty[CY.slot[k] - 1];
    if (CY.ndirty == CY_MAXDIRTY) {
        carry_off("more index pages changed than are held in RAM");
        return NULL;
    }
    uint32_t *e = CY.dirty[CY.ndirty], v = CY.X.tarr[k];
    if (v == NONE)
        memset(e, 0xff, 1024 * 4);
    else {
        if (yv_read(v, ybuf, m, &row) != 1 || !(m[9] & T_INDEX) || le32(m) != k) {
            carry_off("an index page does not read as listed");
            return NULL;
        }
        aesf_cbc(DK_META, row, ybuf, dec, G.c->page);
        for (unsigned i = 0; i < 1024; i++)
            e[i] = le32(dec + 4 * i);
    }
    CY.dirty_k[CY.ndirty] = k;
    CY.slot[k] = (uint16_t)++CY.ndirty;
    return e;
}

/* LPN now at VPN: its old copy's block one valid page less, VPN's one more.  GC: a copy
 * the GC moved; of an LPN iOS's index has unmapped (trimmed: the restore view still holds
 * its old page), iOS keeps it unmapped, as its own GC would. */
static void carry_put(uint32_t lpn, uint32_t vpn, int gc)
{
    if (!CY.on)
        return;
    if (lpn >= CY.total) {
        carry_off("an LPN past YAFTL's disk");
        return;
    }
    uint32_t *e = carry_index(lpn / 1024);
    if (!e)
        return;
    uint32_t old = e[lpn % 1024];
    if (old == NONE && gc)
        return;
    if (old != NONE) {
        if (old / PPSB >= NSB || !CY.X.vd[old / PPSB]) {
            carry_off("a valid-page count would go below zero");
            return;
        }
        CY.X.vd[old / PPSB]--;
    }
    CY.X.vd[vpn / PPSB]++;
    e[lpn % 1024] = vpn;
    CY.moved++;
}

/* room to unmap an LPN of index page K: a trim may not take the last half of the index pages
 * held in RAM from the writes, whose lack of them ends carry mode */
static int carry_trim_room(uint32_t k)
{
    return !CY.on || k >= CX_TOCN || CY.slot[k] || CY.ndirty < CY_MAXDIRTY / 2;
}

/* LPN trimmed: unmapped in iOS's index and its page no longer counted, as YAFTL's own unmap
 * does both (iOS 5.1.1 kernel 0x80760c7c: the index entry FFFFFFFF, validPagesDNo of the old
 * page's block one less, nothing written to the flash) */
static void carry_trim(uint32_t lpn)
{
    if (!CY.on)
        return;
    uint32_t *e = lpn < CY.total ? carry_index(lpn / 1024) : NULL;
    if (!e) {
        carry_off("a trim outside iOS's index");
        return;
    }
    uint32_t old = e[lpn % 1024];
    if (old == NONE)
        return;
    if (old / PPSB >= NSB || !CY.X.vd[old / PPSB]) {
        carry_off("a valid-page count would go below zero");
        return;
    }
    CY.X.vd[old / PPSB]--;
    e[lpn % 1024] = NONE;
}

/* SB taken as the open user block, erased: the previous one is closed (DATA) */
static void carry_open(uint32_t sb)
{
    if (!CY.on)
        return;
    if (CY.X.st[sb] != CXS_FREE) {
        carry_off("a superblock taken that the set does not hold FREE");
        return;
    }
    CY.X.ec[sb]++;
    CY.X.st[CY.cur] = CXS_DATA;
    CY.X.st[sb] = CXS_GC;
    CY.cur = sb;
}

/* SB, a GC victim, about to be erased: FREE with no valid page */
static void carry_erase(uint32_t sb)
{
    if (!CY.on)
        return;
    if (CY.X.vd[sb] || CY.X.vi[sb] || CY.X.st[sb] != CXS_DATA) {
        carry_off("a GC victim keeps valid pages in iOS's count");
        return;
    }
    CY.X.st[sb] = CXS_FREE;
    CY.X.ec[sb]++;
}

/* the whole index (the RAM copies first) recounted per block against validD and validI;
 * every FREE block erased; the statuses within iOS's set; enough FREE blocks */
static int carry_check(void)
{
    static uint8_t dec[MAX_PAGE] __attribute__((aligned(8)));
    static uint32_t vd[CX_MAXSB], vi[CX_MAXSB], tmp[1024];
    const struct cx *X = &CY.X;
    uint8_t m[META_BYTES];
    uint32_t row;
    unsigned nfree = 0;
    memset(vd, 0, sizeof(vd));
    memset(vi, 0, sizeof(vi));
    for (uint32_t k = 0; k < CX_TOCN; k++) {
        uint32_t v = X->tarr[k];
        const uint32_t *e = tmp;
        if (v == NONE)
            continue;
        if (v / PPSB >= NSB)
            return fprintf(stderr, "k48yaftl: carry check: index page %u at vpn %u\n", k, v), -1;
        vi[v / PPSB]++;
        if (CY.slot[k])
            e = CY.dirty[CY.slot[k] - 1];
        else {
            if (yv_read(v, ybuf, m, &row) != 1 || !(m[9] & T_INDEX) || le32(m) != k)
                return fprintf(stderr, "k48yaftl: carry check: index page %u does not read\n", k), -1;
            aesf_cbc(DK_META, row, ybuf, dec, G.c->page);
            for (unsigned i = 0; i < 1024; i++)
                tmp[i] = le32(dec + 4 * i);
        }
        for (unsigned i = 0; i < 1024; i++)
            if (e[i] != NONE) {
                if (e[i] / PPSB >= NSB || k * 1024 + i >= CY.total)
                    return fprintf(stderr, "k48yaftl: carry check: LPN %u maps to vpn %u\n", k * 1024 + i, e[i]),
                           -1;
                vd[e[i] / PPSB]++;
            }
    }
    for (uint32_t b = 0; b < NSB; b++) {
        if (vd[b] != X->vd[b] || vi[b] != X->vi[b])
            return fprintf(stderr, "k48yaftl: carry check: block %u counts %u/%u, the index gives %u/%u\n", b,
                           X->vd[b], X->vi[b], vd[b], vi[b]), -1;
        if (!cx_status_ok(X->st[b]))
            return fprintf(stderr, "k48yaftl: carry check: block %u status %02x\n", b, X->st[b]), -1;
        if (X->st[b] == CXS_FREE) {
            nfree++;
            if (yv_read(b * PPSB, ybuf, m, NULL) != 2)
                return fprintf(stderr, "k48yaftl: carry check: FREE block %u is not erased\n", b), -1;
        }
    }
    if (nfree < KEEP_FREE)
        return fprintf(stderr, "k48yaftl: carry check: %u FREE blocks\n", nfree), -1;
    return 0;
}

/* a FREE block for a new index block, as iOS's allocateNewBlock takes one (the lowest erase
 * count) among those this tool may take (yv_free_ok), when KEEP_FREE others stay FREE and
 * every page of it reads erased; or NONE */
static uint32_t carry_free_block(void)
{
    uint32_t best = NONE, nfree = 0;
    for (uint32_t b = 0; b < NSB; b++)
        if (CY.X.st[b] == CXS_FREE && !is_ctrl(b)) {
            nfree++;
            if ((best == NONE || CY.X.ec[b] < CY.X.ec[best]) && yv_free_ok(b))
                best = b;
        }
    return nfree > KEEP_FREE && best != NONE && yv_free_full(best) ? best : NONE;
}

/* The open index block LIB, full, closed as iOS closes one (its BTOC: the TOC page numbers,
 * type 0x0c, usn 0 for a block opened before the last mount), and NB, erased, the open
 * one from now on.  0, or -1 with nothing more to be written. */
static int carry_index_roll(uint32_t lib, uint32_t nb)
{
    static uint8_t plain[MAX_BTOC * MAX_PAGE] __attribute__((aligned(8))), enc[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t meta[12];
    struct cx *X = &CY.X;
    btoc_encode(X->itoc, NUSER, plain);
    put_meta(meta, 0, 0, 0, T_BTOC | T_INDEX);
    for (unsigned i = 0; i < NBTOC; i++) {
        uint32_t vpn = lib * PPSB + NUSER + i;
        aese_cbc(EK_META, yv_row(vpn), plain + i * G.c->page, enc, G.c->page);
        if (yw_prog(WR_INDEX, vpn, enc, meta) || verify_vpn(vpn, plain + i * G.c->page, meta, DK_META, 0))
            return -1;
    }
    X->st[lib] = CXS_INDEX;
    if (yv_erase(nb))
        return -1;
    X->ec[nb]++;
    X->st[nb] = CXS_IGC;
    memset(X->itoc, 0xff, sizeof(X->itoc));
    return 0;
}

/* the end of a session: the changed index pages, then the set.  CUR, USED, TOC: the open
 * user block, its pages written and their LPNs; USN above every usn on the flash */
static int carry_commit(uint32_t cur, uint32_t used, const uint32_t *toc, uint32_t usn)
{
    static uint8_t plain[MAX_PAGE] __attribute__((aligned(8))), enc[MAX_PAGE] __attribute__((aligned(8)));
    static uint8_t pg[CX_PAGES][MAX_PAGE];
    struct cx *X = &CY.X;
    uint8_t meta[12];
    if (!CY.on)
        return -1;
    if (cur != CY.cur || used > NUSER) {
        carry_off("the open user block is not the one carry mode follows");
        return -1;
    }
    uint32_t lib = le32(X->hdr + CXH_LINDEX), iused = cx_le16(X->hdr + CXH_IUSED), nb = NONE, c0[4];
    if (iused + CY.ndirty > NUSER) {            /* the open index block fills: a new one after it */
        cx_counts(X, c0);
        nb = carry_free_block();
        if (nb == NONE || c0[3] + 1 >= le32(X->hdr + 4) || CY.ndirty > 2 * NUSER - iused) {
            carry_off("no room for the changed index pages, and no index block to take");
            return -1;
        }
    }
    if (!carry_tail_erased(lib, iused) || !carry_tail_erased(X->sb, CY.next)) {
        carry_off("the open index block's tail or the next slot is not erased");
        return -1;
    }
    /* 1. the changed index pages, in iOS's open index block */
    if (CY.ndirty)
        carry_allow(lib);
    for (unsigned i = 0; i < CY.ndirty; i++) {
        if (iused == NUSER) {
            if (nb == NONE || carry_index_roll(lib, nb)) {
                carry_off("the full index block could not be closed, or a new one taken");
                return -1;
            }
            lib = nb;
            nb = NONE;
            iused = 0;
        }
        uint32_t k = CY.dirty_k[i], vpn = lib * PPSB + iused, old = X->tarr[k];
        for (unsigned j = 0; j < 1024; j++)
            cx_put32(plain + 4 * j, CY.dirty[i][j]);
        aese_cbc(EK_META, yv_row(vpn), plain, enc, G.c->page);
        put_meta(meta, k, usn, 0, T_INDEX);
        if (yw_prog(WR_INDEX, vpn, enc, meta) || verify_vpn(vpn, plain, meta, DK_META, 0)) {
            carry_off("an index page failed");
            return -1;
        }
        if (old != NONE) {
            if (!X->vi[old / PPSB]) {
                carry_off("a valid index count would go below zero");
                return -1;
            }
            X->vi[old / PPSB]--;
        }
        X->vi[lib]++;
        X->tarr[k] = vpn;
        X->itoc[iused++] = k;
    }
    /* 2. the set */
    uint32_t W = usn + 1, c[4];
    cx_put32(X->hdr + CXH_LUSER, cur);
    cx_put16(X->hdr + CXH_LUSED, (uint16_t)used);
    for (uint32_t i = 0; i < CX_TOCPP; i++)
        X->utoc[i] = i < used ? toc[i] : NONE;
    cx_put32(X->hdr + CXH_LINDEX, lib);
    cx_put16(X->hdr + CXH_IUSED, (uint16_t)iused);
    cx_put32(X->hdr + CXH_USN, W);
    cx_put32(X->hdr + CXH_USN2, W);
    cx_counts(X, c);
    for (int i = 0; i < 4; i++)
        cx_put32(X->hdr + 0x1c + 4 * i, c[i]);
    if (memcmp(X->hdr, "CX01", 4) || carry_check()) {
        carry_off("the set failed its check");
        return -1;
    }
    cx_encode(X, pg);
    carry_allow(X->sb);
    put_meta(meta, 0, W, 0, T_CTX);
    for (unsigned p = 0; p < CX_PAGES; p++) {           /* page 15, the counts, last */
        uint32_t vpn = X->sb * PPSB + CY.next + p;
        aese_cbc(EK_META, yv_row(vpn), pg[p], enc, G.c->page);
        if (yw_prog(WR_SET, vpn, enc, meta) || verify_vpn(vpn, pg[p], meta, DK_META, 0)) {
            carry_off("a page of the set failed: its slot stays incomplete");
            return -1;
        }
    }
    printf("carry mode: set W %08x written at superblock %u page %u: %llu page(s) moved, %u index page(s); "
           "iOS's next mount is a quick one\n", W, X->sb, CY.next, (unsigned long long)CY.moved, CY.ndirty);
    CY.on = 0;
    return 0;
}

/* The map from iOS's index instead of the flash: when the newest set describes the flash
 * exactly, its index is the map (it differs from what a restore rebuilds only by iOS's
 * trims, which stay unmapped here).  The superblocks' first pages are surveyed (ctl_find's
 * checks need them); no first page and neither open block's last page may carry a usn
 * above the set's, so that the writer's usn base can come from the set; the GC's
 * candidates are the blocks the set holds as closed data, with its valid-page counts.  The
 * map's blocks are filled from their index pages when first used (carry_fault):
 * map_prealloc fills the served partitions' at the start.  0, or -1 and the map empty. */
static uint32_t ctx_tarr[CX_TOCN];
static uint16_t ctx_vd[CX_MAXSB];
static int map_fault_bad;               /* an index page did not read: no GC erase, no write */

static void carry_fault(uint32_t mb)
{
    static uint8_t dec[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t m[META_BYTES];
    uint32_t row, v = mb < CX_TOCN ? ctx_tarr[mb] : NONE;
    uint32_t *q = map_chunk_alloc();
    if (!q) {
        map_fault_bad = 1;
        carry_off("no memory for the map");
        return;
    }
    memset(q, 0xff, MB_LPNS * 4);
    if (v != NONE) {
        if (yv_read(v, ybuf, m, &row) != 1 || !(m[9] & T_INDEX) || le32(m) != mb) {
            fprintf(stderr, "k48yaftl: index page %u at vpn %u does not read: no more writes or GC\n", mb, v);
            map_fault_bad = 1;
            carry_off("an index page does not read");
            return;
        }
        aesf_cbc(DK_META, row, ybuf, dec, G.c->page);
        for (unsigned i = 0; i < MB_LPNS; i++) {
            q[i] = le32(dec + 4 * i);
            mapped += q[i] != NONE;
        }
    }
    l2v[mb] = q;
    nmapblocks++;
}

static int map_skip(const char *why)
{
    printf("map: from the flash, not from iOS's index: %s\n", why);
    return -1;
}

static int carry_map(void)
{
    static struct cx X;
    static uint8_t pg[CX_PAGES][MAX_PAGE];
    struct ctl C;
    uint8_t m[META_BYTES];
    uint64_t t0 = now_us();
    map_ctx_W = 0;
    map_fault_bad = 0;
    map_survey_only = 1;
    int r = build_map(1);
    map_survey_only = 0;
    if (r || ctl_find(&C, 0))
        return -1;
    if (C.changed)
        return map_skip("iOS changed the flash after its set");
    if (cx_load(C.sb, C.set_off, &X, pg) || X.W != C.W)
        return map_skip("the newest set does not load");
    for (uint32_t sb = 0; sb < NSB; sb++)
        if (!is_ctrl(sb) && sbinfo[sb].st == 1 && sbinfo[sb].usn != NONE && sbinfo[sb].usn > C.W)
            return map_skip("a superblock newer than the set");
    uint32_t blk[2] = { le32(X.hdr + CXH_LUSER), le32(X.hdr + CXH_LINDEX) };
    uint32_t used[2] = { cx_le16(X.hdr + CXH_LUSED), cx_le16(X.hdr + CXH_IUSED) };
    for (int k = 0; k < 2; k++)
        if (blk[k] >= NSB || used[k] > NUSER ||
            (used[k] && (yv_read(blk[k] * PPSB + used[k] - 1, ybuf, m, NULL) != 1 || le32(m + 4) > C.W)))
            return map_skip("an open block's last page is not as the set has it");
    for (uint32_t k = 0; k < CX_TOCN; k++)
        if (X.tarr[k] != NONE && X.tarr[k] / PPSB >= NSB)
            return map_skip("an index page out of range");
    memcpy(ctx_tarr, X.tarr, sizeof(ctx_tarr));
    for (uint32_t sb = 0; sb < NSB; sb++) {
        sbinfo[sb].btoc = X.st[sb] == CXS_DATA;
        ctx_vd[sb] = X.vd[sb];
    }
    map_fault = carry_fault;
    map_ctx_W = C.W;
    printf("map from iOS's index (set W %08x), its pages read as used (%u ms)\n", C.W, ms_since(t0));
    return 0;
}
