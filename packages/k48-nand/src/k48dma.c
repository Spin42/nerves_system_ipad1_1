// SPDX-License-Identifier: GPL-2.0-only
/*
 * k48dma -- page reads through the A4's DMA controller (CDMA) and its inline
 * AES filter, for k48nand.c, which includes this file: the CPU neither takes
 * the page from the FIFO nor decrypts it.
 *
 * What is known, and from where.  "IOP" is the firmware iOS 5.1.1 (9B206) runs
 * on the A4's I/O processor, where its H2FMI and CDMA drivers live
 * (drivers/apple/cdma/cdma.c, drivers/apple/h2fmi/H2fmi_read.c); "kernel" is
 * AppleCDMA.kext of the same build; openiBoot is plat-a4/cdma.c, iDroid
 * drivers/dma/apple-cdma.c.  Where they differ the IOP is followed.
 *
 *  CDMA 0x87000000, AES filter 0x87800000 (device tree: cdma, 37 channels).
 *  PMGR clock gate 0x14 (openiBoot, iDroid; iOS's device tree names none).
 *
 *  0x87000000 + 4 * (ch / 32):  +0x00 channel clock on (write 1 << ch % 32),
 *      +0x08 off, +0x10 state.  A channel's registers are only touched while
 *      its clock is on (the kernel panics on "Reading CSR register while
 *      channel is disabled"; the IOP's register dump turns each one on first).
 *  0x87000000 + (ch << 12), the IOP's names:
 *      +0x00 CSR  bit 0 go, bit 1 stop/reset (written alone), bit 3 take the
 *                 command chain at CAR, bit 7 memory to memory (kernel 0x88,
 *                 openiBoot 0x80), bits 8-15 AES filter context, bits 16-17
 *                 state (1 = running), bit 18 error, bit 19 complete (write 1
 *                 to clear), bit 20 "CIR"; started with 0x1c0009.
 *      +0x04 DCR  bit 1 memory -> peripheral (clear: peripheral -> memory),
 *                 bits 2-3 log2 of the peripheral word (1, 2, 4 bytes),
 *                 bits 4-6 log2 of the burst (1-32 words), bits 16-21 request.
 *      +0x08 DAR  the peripheral's FIFO register.
 *      +0x0c DBR  bytes left.
 *      +0x10 MAR, +0x14 CAR (command chain), +0x18 error state,
 *      +0x20.. the command in progress (NXT, CMD, ADDR, LEN).
 *  A command is 0x20 bytes: next (physical), cmd, address (physical), length,
 *  IV[4].  cmd 2: load the IV into the channel's filter; 3: data; 0x100: last;
 *  0x10000: through the filter; 0x20000: first of a CBC chain; 0: end.  The
 *  IOP writes an IV command, then 0x30003 | 0x100 data commands per page.
 *  0x87800000 + (ctx << 12): +0x00 filter CSR = channel << 8 | 0x20000 CBC |
 *      0x10000 encrypt | 0x40000 / 0x80000 192 / 256-bit | 0x100000 the key in
 *      +0x20..; +0x10 IV; +0x20 key, as little-endian words of the key bytes.
 *      The IOP hands contexts 2-7 to peripheral channels; the kernel uses
 *      context 1 with channel 1 for memory-to-memory AES.
 *
 *  H2FMI reads (IOP, 0x46c4 and 0x5200): FMI_CTRL 3, then the data channel
 *  (FMI0 5, FMI1 7; FIFO 0x81200014 / 0x81300014, request 1 / 3, word 4,
 *  burst 8, with the AES filter) and the metadata channel (6, 8; +0x18,
 *  request 2 / 4, word 1, burst 1, 10 bytes a page, no filter).  At the end it
 *  waits for both channels, stops them (CSR 2 while running, 10 ms at most)
 *  and turns their clocks off.
 *
 *  Guessed: that nothing in the Linux system uses CDMA (no driver in its
 *  device tree does; `k48dma state` shows what is on); the memory-to-memory
 *  pairing of channels 1 and 2 (openiBoot aes_hw_crypto_cmd only).
 *
 * Memory.  The engine works on physical addresses, so its buffers and command
 * chains live in a carve-out the kernel never maps or allocates: a
 * /reserved-memory node, compatible "k48,dma-pool", with no-map.  Its address
 * comes from the running kernel's device tree, never from the command line.
 * /dev/mem opened O_SYNC maps it non-cacheable (arch/arm phys_mem_access_prot:
 * write-combine for RAM pages), so neither L1 nor L2 ever holds a line of it,
 * and a dsb drains the write buffer before the engine is started.
 *
 * Page loads for the writer (k48nandw.c), memory -> FIFO, are a second switch
 * (dma_tx_mode, off by default) with values of their own:
 *  - DCR bit 1, the rest of DCR, the channels, FIFOs and requests as for reads:
 *    IOP 0x46c4 calls the same start for both, direction 1 when the command is
 *    a write (+0x90 != 1), and 0x10d14-0x10e30 turns direction 1 into DCR | 2;
 *    openiBoot dma_init_channel the same;
 *  - filter CSR 0x30000 where a read has 0x20000: IOP 0x10124-0x10140 and
 *    openiBoot dma_set_aes; the key registers are written alike both ways;
 *  - the order: both channels started, then 80h and the address, then FMI_CTRL 5
 *    (IOP 0x5edc-0x5f30, 0x6424); the metadata channel without a filter.
 *  One page a load, from two buffers per bus (one being loaded, one being
 *  filled) that no read can be sent to.
 *
 * The engine cannot leave the pool: every chain is read back from the pool and
 * checked (addresses, lengths, links, total) before CAR and CSR are written;
 * cdma_wr() lets through only channels 5-8 (1 and 2 for the test), only their
 * FIFO addresses, only peripheral -> memory (but for a page load being set up,
 * then only the values of that load), only pool addresses for CAR; a
 * failure stops every channel, waits for it and switches DMA off for the
 * process, as does exit and every catchable fatal signal.  A process killed
 * with SIGKILL leaves at most one page transfer armed, still pointing into
 * the pool: the next start finds it and refuses until `k48dma stop`.
 *
 * Off unless K48NAND_DMA=1 is in the environment (or a tool sets dma_mode).  The
 * first 64 pages of each bus are also read by PIO and compared (data, metadata,
 * ECC results); any error, timeout or difference switches the engine off for
 * the rest of the process and the page is read by PIO.
 */

#if (!defined(K48NAND_HOST) && !defined(K48NAND_KERNEL)) || defined(K48DMA_FAKE)
#define K48DMA 1
#endif

struct dma_key {
    const uint32_t *dk;         /* DK_USER, DK_META or NULL: as stored */
    uint32_t seed;
};

#ifndef K48DMA

static int dma_mode;
static void k48dma_want(const uint32_t *dk, uint32_t seed) { }
static void k48dma_want_ahead(int bus, int ce, uint32_t row, const uint32_t *dk, uint32_t seed) { }
static int k48dma_take(const uint8_t *data, const uint32_t *dk, uint32_t seed) { return 0; }
static int k48dma_begin(int bus, int ce, uint32_t row, int ahead) { return -1; }
static int k48dma_start(int bus, const struct dma_key *k) { return -1; }
static int k48dma_end(int bus, uint8_t *data, uint8_t *meta) { return -1; }
static void dma_give_up(const char *why) { }
static void k48dma_cancel(int bus) { }
static int k48dma_poll(int bus) { return -1; }
static void k48dma_untag(void) { }
static struct dma_key dma_cur;
static int dma_tx_mode __attribute__((unused));
static int k48dma_tx_ok(void) { return 0; }
static int k48dma_tx_fill(int bus, int slot, const struct dma_key *k, const uint8_t *data, const uint8_t *meta) { return -1; }
static int k48dma_tx_start(int bus, int slot, const struct dma_key *k) { return -1; }
static int k48dma_tx_end(int bus) { return -1; }
static void k48dma_tx_off(const char *why) { }
static const uint8_t *dma_tag_ptr(void) { return NULL; }
static void dma_tag_set(const uint8_t *p) { }
static int k48dma_verify_due(int bus) { return 0; }
static void k48dma_verify(int bus, uint8_t *data, uint8_t *meta, const uint8_t *vdata, const uint8_t *vmeta,
                          int same_ecc) { }

#else /* K48DMA */

#ifndef K48DMA_FAKE
#include <dirent.h>
#endif

static uint32_t le32(const uint8_t *p);

#define CDMA_PA         0x87000000u
#define CDMA_FILT_PA    0x87800000u
#define GATE_CDMA       (0x10u + 4 * 0x14u)     /* from PMGR_PA: 0xbf101060 */
#define RAM_LO          0x40000000u             /* the K48's RAM under Linux */
#define RAM_HI          0x4f6fc000u

#define CDMA_EN         0x00
#define CDMA_DIS        0x08
#define CDMA_STATE      0x10
#define C_CSR           0x00
#define C_DCR           0x04
#define C_DAR           0x08
#define C_DBR           0x0c
#define C_MAR           0x10
#define C_CAR           0x14
#define C_ERR           0x18
#define C_CMD           0x20
#define F_CSR           0x00
#define F_IV            0x10
#define F_KEY           0x20

#define CSR_GO          0x00000001u
#define CSR_STOP        0x00000002u
#define CSR_CHAIN       0x00000008u
#define CSR_M2M         0x00000080u
#define CSR_STATE       0x00030000u
#define CSR_RUNNING     0x00010000u
#define CSR_ERROR       0x00040000u
#define CSR_DONE        0x00080000u
#define CSR_IRQS        0x001c0000u             /* as both drivers start a channel */
#define CSR_START       (CSR_IRQS | CSR_CHAIN | CSR_GO)

#define CMD_IV          0x00000002u
#define CMD_DATA        0x00000003u
#define CMD_LAST        0x00000100u
#define CMD_AES         0x00010000u
#define CMD_AES_FIRST   0x00020000u

#define FILT_ENCRYPT    0x00010000u
#define FILT_CBC        0x00020000u
#define FILT_KEY        0x00100000u

#define CH_DATA(b)      (5 + 2 * (b))
#define CH_META(b)      (6 + 2 * (b))
#define CH_M2M_SRC      1
#define CH_M2M_DST      2
#define CTX_FMI(b)      (2 + (b))
#define CTX_M2M         1
#define REQ_DATA(b)     (1u + 2 * (b))
#define REQ_META(b)     (2u + 2 * (b))
#define DCR_DATA(b)     (REQ_DATA(b) << 16 | 2u << 2 | 3u << 4)        /* 4-byte words, bursts of 8 */
#define DCR_META(b)     (REQ_META(b) << 16)                            /* bytes, one at a time */
#define CDMA_SIZE       0x26000u                /* the device tree's: the global page, 37 channels */
#define CDMA_FILT_SIZE  0x9000u

/* The pool: a quarter per bus, then the memory-to-memory test's. */
#define POOL_MIN        0x10000u
#define PB(b)           ((uint32_t)(b) * 0x4000u)
#define PB_CHAIN_D      0x0000u
#define PB_CHAIN_M      0x0100u
#define PB_META         0x0200u
#define PB_DATA         0x1000u
#define PM2M            0x8000u
#define PM2M_CHAIN_S    (PM2M + 0x0000u)
#define PM2M_CHAIN_D    (PM2M + 0x0100u)
#define PM2M_SRC        (PM2M + 0x1000u)
#define PM2M_DST        (PM2M + 0x3000u)
#define SEG             0x20u

/* Page loads: past what reads and the test use, two slots a bus, each laid out like a
 * bus's quarter. */
#define PTX(b, slot)    (POOL_MIN + (uint32_t)(b) * 0x8000u + (uint32_t)(slot) * 0x4000u)
#define POOL_TX_MIN     (POOL_MIN + 0x10000u)
#define DCR_OUT         0x00000002u             /* memory -> peripheral */

static int dma_mode;            /* 1: read_page uses the engine */
static int dma_ready;           /* setup done: 1 usable, -1 not */
static int dma_gave_up;         /* a failure: PIO from here on */
static int dma_tx_mode;         /* 1: the writer's page loads use the engine */
static int dma_tx_ready;        /* their part of the pool: 1 usable, -1 not */
static int dma_tx_bus = -1;     /* the bus a page load is being set up for, */
static int dma_tx_slot;         /* and from which slot */
static int dma_m2m_ok;          /* channels 1 and 2 may be written (the test) */
static uint32_t pool_pa, pool_size;
static uint8_t *pool;
static unsigned dma_pages, dma_decrypted, dma_reencrypted, dma_fallbacks, dma_verified;
#define DMA_VERIFY      64                      /* pages per bus also read by PIO and compared */
static unsigned dma_verify_left[NBUS] = { DMA_VERIFY, DMA_VERIFY };

static struct dma_key dma_cur;                  /* what read_page's caller asked for */
static struct {
    int on, ce;
    uint32_t row;
    struct dma_key k;
} dma_await[NBUS];                              /* what the armed page's reader will ask for */
static struct {
    int on;
    struct dma_key k;
} dma_fly[NBUS];                                /* a transfer the engine is making */
static struct {
    const uint8_t *p;
    struct dma_key k;
} dma_tag;                                      /* a buffer read_page left decrypted */

/* ---- registers ------------------------------------------------------------------ */

#ifndef K48DMA_FAKE
static volatile uint32_t *cdma_g, *cdma_f;

static inline uint32_t cdma_mmio_rd(int filt, uint32_t off)
{
    return (filt ? cdma_f : cdma_g)[off / 4];
}

static inline void cdma_mmio_wr(int filt, uint32_t off, uint32_t v)
{
    (filt ? cdma_f : cdma_g)[off / 4] = v;
}

/* the pool's writes have reached the RAM before the engine reads it */
static inline void pool_sync(void)
{
    __asm__ volatile("dsb" : : : "memory");
}
#else
uint32_t cdma_mmio_rd(int filt, uint32_t off);
void cdma_mmio_wr(int filt, uint32_t off, uint32_t v);
void pool_sync(void);
#endif

static int pool_has(uint32_t pa, uint32_t len)
{
    return pool && len && len <= pool_size && pa >= pool_pa && pa - pool_pa <= pool_size - len;
}

static int dma_chan_ok(uint32_t ch)
{
    return (ch >= 5 && ch <= 8) || (dma_m2m_ok && (ch == CH_M2M_SRC || ch == CH_M2M_DST));
}

/* What decides where a transfer goes, while a page load is set up on dma_tx_bus: that
 * load's values and no other. */
static int cdma_tx_allowed(int filt, uint32_t n, uint32_t r, uint32_t v)
{
    int bus = dma_tx_bus;
    if (filt)
        return r == F_CSR && n == (uint32_t)CTX_FMI(bus) &&
               v == ((uint32_t)CH_DATA(bus) << 8 | FILT_CBC | FILT_ENCRYPT | FILT_KEY);
    if (n != (uint32_t)CH_DATA(bus) && n != (uint32_t)CH_META(bus))
        return 0;
    int meta = n == (uint32_t)CH_META(bus);
    switch (r) {
    case C_DCR: return v == ((meta ? DCR_META(bus) : DCR_DATA(bus)) | DCR_OUT);
    case C_DBR: return v == (meta ? META_BYTES : G.c->page);
    case C_CAR: return v == pool_pa + PTX(bus, dma_tx_slot) + (meta ? PB_CHAIN_M : PB_CHAIN_D);
    }
    return 0;
}

/* The only values this file writes to the CDMA and its filter. */
static int cdma_wr_allowed(int filt, uint32_t off, uint32_t v)
{
    uint32_t n = off >> 12, r = off & 0xfff;
    if (dma_tx_bus >= 0 && (filt ? r == F_CSR : n && (r == C_DCR || r == C_DBR || r == C_CAR)))
        return cdma_tx_allowed(filt, n, r, v);
    if (filt) {
        if (!(n == CTX_FMI(0) || n == CTX_FMI(1) || (dma_m2m_ok && n == CTX_M2M)))
            return 0;
        if (r == F_CSR) {       /* AES-128-CBC decrypt with the key registers, for our channel */
            uint32_t ch = n == CTX_M2M ? CH_M2M_SRC : CH_DATA(n - CTX_FMI(0));
            return v == (ch << 8 | FILT_CBC | FILT_KEY);
        }
        if (r >= F_KEY && r < F_KEY + 16 && !(r & 3))
            return 1;
        return n == CTX_M2M && r >= F_IV && r < F_IV + 16 && !(r & 3);
    }
    if (n == 0) {               /* channel clocks: ours only, the first 32 */
        uint32_t ours = 0x1e0 | (dma_m2m_ok ? 6 : 0);
        return (r == CDMA_EN || r == CDMA_DIS) && v && !(v & ~ours);
    }
    if (!dma_chan_ok(n))
        return 0;
    if (n == CH_M2M_SRC || n == CH_M2M_DST)
        switch (r) {
        case C_CSR: {
            uint32_t run = CSR_IRQS | CSR_M2M | (n == CH_M2M_SRC ? CTX_M2M << 8 : 0);
            return v == CSR_STOP || v == CSR_DONE || (v & ~(CSR_CHAIN | CSR_GO)) == run;
        }
        case C_DBR: return v && v <= 0x2000 && !(v & 15);
        case C_CAR: return pool_has(v, SEG) && v - pool_pa < POOL_MIN && !(v & (SEG - 1));
        }
    else {
        int bus = (n - 5) / 2, meta = (n - 5) & 1;
        switch (r) {
        case C_CSR:
            return v == CSR_STOP || v == CSR_DONE || v == CSR_ERROR || v == CSR_START ||
                   (!meta && v == (CSR_START | (uint32_t)CTX_FMI(bus) << 8));
        case C_DCR: return v == (meta ? DCR_META(bus) : DCR_DATA(bus));        /* never memory -> FIFO */
        case C_DAR: return v == FMI_PA(bus) + (meta ? FMI_META : FMI_DATA);
        case C_DBR: return meta ? v == META_BYTES : v && v <= MAX_PAGE && !(v & 0x3ff);
        case C_CAR: return pool_has(v, SEG) && v - pool_pa < POOL_MIN && !(v & (SEG - 1));
        }
    }
    return 0;
}

static void cdma_wr(int filt, uint32_t off, uint32_t v)
{
    if (!cdma_wr_allowed(filt, off, v)) {
        fprintf(stderr, "k48nand: refusing %s 0x%08x <- 0x%08x: not on the DMA list\n",
                filt ? "CDMA filter" : "CDMA", (filt ? CDMA_FILT_PA : CDMA_PA) + off, v);
        die("CDMA register write outside the allowlist");
        return;
    }
    if (k48_dead)
        return;
    if (trace)
        printf("    W %s 0x%08x <- 0x%08x\n", filt ? "FILT" : "CDMA", (filt ? CDMA_FILT_PA : CDMA_PA) + off, v);
    cdma_mmio_wr(filt, off, v);
}

static int chan_clocked(int ch)
{
    return !!(cdma_mmio_rd(0, CDMA_STATE) & 1u << ch);
}

/* a channel register: its clock must be on */
static uint32_t chan_rd(int ch, uint32_t r)
{
    return cdma_mmio_rd(0, (uint32_t)ch << 12 | r);
}

static int chan_clock_on(int ch)
{
    if (chan_clocked(ch))
        return 0;
    cdma_wr(0, CDMA_EN, 1u << ch);
    return chan_clocked(ch) ? 0 : -1;
}

static void chan_clock_off(int ch)
{
    if (chan_clocked(ch))
        cdma_wr(0, CDMA_DIS, 1u << ch);
}

/* CSR 2 to a running channel, then at most 10 ms for it to leave that state
 * (IOP dma_cancel).  -1 when it stays there: its clock is then turned off. */
static int chan_stop(int ch)
{
    uint64_t t0 = 0;
    if (!chan_clocked(ch))
        return 0;
    if ((chan_rd(ch, C_CSR) & CSR_STATE) != CSR_RUNNING)
        return 0;
    cdma_wr(0, (uint32_t)ch << 12 | C_CSR, CSR_STOP);
    while ((chan_rd(ch, C_CSR) & CSR_STATE) == CSR_RUNNING)
        if (!t0)
            t0 = now_us();
        else if (now_us() - t0 > 10000) {
            fprintf(stderr, "k48nand: CDMA channel %d does not stop (CSR 0x%08x): its clock goes off\n", ch,
                    chan_rd(ch, C_CSR));
            chan_clock_off(ch);
            return -1;
        }
    return 0;
}

/* ---- command chains ------------------------------------------------------------- */

static void pool_put32(uint32_t off, uint32_t v)
{
    memcpy(pool + off, &v, 4);
}

static uint32_t pool_get32(uint32_t off)
{
    uint32_t v;
    memcpy(&v, pool + off, 4);
    return v;
}

/* one command at OFF; the next one follows it */
static uint32_t seg_put(uint32_t off, uint32_t cmd, uint32_t addr_off, uint32_t len, const uint8_t *iv)
{
    pool_put32(off + 0, pool_pa + off + SEG);
    pool_put32(off + 4, cmd);
    pool_put32(off + 8, cmd & 1 ? pool_pa + addr_off : 0);
    pool_put32(off + 12, len);
    if (iv)
        memcpy(pool + off + 16, iv, 16);
    else
        memset(pool + off + 16, 0, 16);
    return off + SEG;
}

/* data goes to a bus's buffers or the test's, never onto a command chain */
static int pool_data_ok(uint32_t off, uint32_t len)
{
    uint32_t lo, hi;
    if (off < PM2M) {
        lo = off / 0x4000 * 0x4000 + PB_META;
        hi = off / 0x4000 * 0x4000 + 0x4000;
    } else {
        lo = PM2M_SRC;
        hi = POOL_MIN;
    }
    return len && off >= lo && off < hi && len <= hi - off;
}

/* The chain as the engine will walk it, read back from the pool: commands and
 * data inside the pool, word-aligned, TOTAL bytes in all, a last command
 * within 4.  0 when it may be started. */
static int chain_check(uint32_t off, uint32_t total)
{
    uint32_t pa = pool_pa + off, sum = 0;
    if (!pool || off >= pool_size)
        return -1;
    for (int n = 0; n < 4; n++) {
        if (!pool_has(pa, 2 * SEG) || (pa & (SEG - 1)))
            return -1;
        uint32_t o = pa - pool_pa, nxt = pool_get32(o), cmd = pool_get32(o + 4);
        uint32_t addr = pool_get32(o + 8), len = pool_get32(o + 12);
        if (cmd == CMD_IV) {
            if (n)
                return -1;
        } else {
            if ((cmd & ~(CMD_LAST | CMD_AES | CMD_AES_FIRST)) != CMD_DATA)
                return -1;
            if (!pool_has(addr, len) || (addr & 3) || sum + len < sum)
                return -1;
            if (!pool_data_ok(addr - pool_pa, len))
                return -1;
            sum += len;
            if (cmd & CMD_LAST)
                return sum == total && nxt == pa + SEG && pool_get32(o + SEG + 4) == 0 ? 0 : -1;
        }
        if (nxt != pa + SEG)
            return -1;
        pa = nxt;
    }
    return -1;
}

/* the chains of a page load on BUS from SLOT, read back from the pool: exactly the ones wanted */
static int tx_chain_check(int bus, int slot, int meta, int aes)
{
    uint32_t base = PTX(bus, slot), o = base + (meta ? PB_CHAIN_M : PB_CHAIN_D);
    if (aes) {
        if (pool_get32(o) != pool_pa + o + SEG || pool_get32(o + 4) != CMD_IV)
            return -1;
        o += SEG;
    }
    return pool_get32(o) == pool_pa + o + SEG &&
           pool_get32(o + 4) == (CMD_DATA | CMD_LAST | (aes ? CMD_AES | CMD_AES_FIRST : 0)) &&
           pool_get32(o + 8) == pool_pa + base + (meta ? PB_META : PB_DATA) &&
           pool_get32(o + 12) == (meta ? META_BYTES : G.c->page) && pool_get32(o + SEG + 4) == 0 ? 0 : -1;
}

static const uint8_t *dma_key_bytes(const uint32_t *dk)
{
    return dk == DK_USER ? KEY_USER : dk == DK_META ? KEY_META : NULL;
}

static int dma_key_eq(const struct dma_key *a, const struct dma_key *b)
{
    return a->dk == b->dk && (!a->dk || a->seed == b->seed);
}

/* ---- stopping ------------------------------------------------------------------- */

/* Every channel of ours stopped and its clock off; no stdio (signal handlers).
 * -1 when one would not stop. */
static int dma_halt(void)
{
    int r = 0;
    if (dma_ready != 1 || k48_dead)
        return 0;
    for (int ch = 1; ch <= 8; ch++) {
        if (!dma_chan_ok(ch))
            continue;
        if (chan_clocked(ch)) {
            uint64_t n = 0;
            if ((chan_rd(ch, C_CSR) & CSR_STATE) == CSR_RUNNING) {
                cdma_mmio_wr(0, (uint32_t)ch << 12 | C_CSR, CSR_STOP);
                while ((chan_rd(ch, C_CSR) & CSR_STATE) == CSR_RUNNING && n < 50000)
                    n++;                /* 0.2 us a read: 10 ms */
                r |= n >= 50000 ? -1 : 0;
            }
            cdma_mmio_wr(0, CDMA_DIS, 1u << ch);
        }
    }
    for (int b = 0; b < NBUS; b++)
        dma_fly[b].on = 0;
    return r;
}

/* DMA is over for this process: PIO from here on. */
static void dma_give_up(const char *why)
{
    if (dma_gave_up)
        return;
    dma_gave_up = 1;
    dma_mode = 0;
    dma_fallbacks++;
    fprintf(stderr, "k48nand: DMA: %s -- engine stopped, PIO from here on\n", why);
    if (dma_halt())
        fprintf(stderr, "k48nand: DMA: a channel did not stop within 10 ms; its clock is off\n");
}

#ifndef K48DMA_FAKE
static void dma_atexit(void)
{
    dma_halt();
}

static void dma_fatal(int sig)
{
    dma_halt();
    signal(sig, SIG_DFL);
    raise(sig);
}
#endif

/* ---- setup ---------------------------------------------------------------------- */

#ifndef K48DMA_FAKE
static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static int read_small(const char *name, uint8_t *buf, size_t max)
{
    int fd = open(name, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, max);
    if (fd >= 0)
        close(fd);
    return (int)n;
}

/* The carve-out, as the running kernel's device tree describes it: a child of
 * /reserved-memory, compatible "k48,dma-pool", with no-map, inside the RAM. */
static int pool_find(uint32_t *pa, uint32_t *size)
{
    static const char dir[] = "/proc/device-tree/reserved-memory";
    char name[400];
    uint8_t buf[64];
    struct dirent *e;
    DIR *d = opendir(dir);
    int r = -1;
    if (!d) {
        fprintf(stderr, "k48nand: DMA: no %s: this kernel has no DMA pool\n", dir);
        return -1;
    }
    while (r && (e = readdir(d))) {
        struct stat st;
        int n;
        if (e->d_name[0] == '.')
            continue;
        snprintf(name, sizeof(name), "%s/%s/compatible", dir, e->d_name);
        n = read_small(name, buf, sizeof(buf) - 1);
        if (n <= 0 || !compatible_has((char *)buf, n, "k48,dma-pool"))
            continue;
        snprintf(name, sizeof(name), "%s/%s/no-map", dir, e->d_name);
        if (stat(name, &st)) {
            fprintf(stderr, "k48nand: DMA: %s/%s has no no-map: the kernel may use that memory\n", dir, e->d_name);
            break;
        }
        snprintf(name, sizeof(name), "%s/%s/reg", dir, e->d_name);
        if (read_small(name, buf, sizeof(buf)) != 8) {
            fprintf(stderr, "k48nand: DMA: %s is not one <address size> pair\n", name);
            break;
        }
        *pa = be32(buf);
        *size = be32(buf + 4);
        r = 0;
    }
    closedir(d);
    if (r)
        return -1;
    if ((*pa & 0xfff) || (*size & 0xfff) || *size < POOL_MIN || *size > 0x1000000 || *pa < RAM_LO ||
        *pa > RAM_HI - *size) {
        fprintf(stderr, "k48nand: DMA: pool 0x%08x + 0x%x is not a page-aligned part of the RAM\n", *pa, *size);
        return -1;
    }
    return 0;
}

/* the CDMA and filter registers; with POOL the carve-out too */
static int dma_map(int with_pool)
{
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) {
        perror("/dev/mem");
        return -1;
    }
    if (!cdma_g) {
        void *g = mmap(NULL, CDMA_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, CDMA_PA);
        void *f = mmap(NULL, CDMA_FILT_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, CDMA_FILT_PA);
        if (g == MAP_FAILED || f == MAP_FAILED) {
            perror("mmap /dev/mem (CDMA)");
            close(fd);
            return -1;
        }
        cdma_g = g;
        cdma_f = f;
    }
    if (with_pool && !pool) {
        void *p = mmap(NULL, pool_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, pool_pa);
        if (p == MAP_FAILED) {
            perror("mmap /dev/mem (DMA pool)");
            close(fd);
            return -1;
        }
        pool = p;
    }
    close(fd);
    return 0;
}
#else
int pool_find(uint32_t *pa, uint32_t *size);
int dma_map(int with_pool);
#endif

static int cdma_gate_is_on(void)
{
    uint32_t v = mmio_rd(-1, 0, GATE_CDMA);
    return (v & 0xf) == 0xf && (v >> 4 & 0xf) == 0xf;
}

/* PMGR gate 0x14 on, as gate_set_on does the FMI's */
static int cdma_gate_on(void)
{
    uint32_t v = mmio_rd(-1, 0, GATE_CDMA);
    uint64_t t0 = now_us();
    if (k48_dead)
        return -1;
    if (trace)
        printf("    W PMGR 0x%08x       <- 0x%08x\n", PMGR_PA + GATE_CDMA, v | 0xf);
    mmio_wr(-1, 0, GATE_CDMA, v | 0xf);
    while (!cdma_gate_is_on())
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "k48nand: DMA: PMGR 0x%08x stuck at 0x%08x\n", PMGR_PA + GATE_CDMA,
                    mmio_rd(-1, 0, GATE_CDMA));
            return -1;
        }
    return 0;
}

/* Once: the pool, the mappings, the gate; nothing of ours may be running.
 * GATE: turn the CDMA's clock gate on when it is off (else that is refused).
 * 0 when the engine may be used. */
static int k48dma_setup(int gate)
{
    if (dma_ready)
        return dma_ready == 1 ? 0 : -1;
    dma_ready = -1;
    if (pool_find(&pool_pa, &pool_size) || dma_map(1))
        return -1;
    /* the pool is memory, and ours: a pattern survives in it */
    for (uint32_t o = 0; o < POOL_MIN; o += 0x1000) {
        pool_put32(o + 0xffc, 0x6b343864u ^ o);
        pool_sync();
        if (pool_get32(o + 0xffc) != (0x6b343864u ^ o)) {
            fprintf(stderr, "k48nand: DMA: the pool at 0x%08x does not hold what is written to it\n", pool_pa + o);
            return -1;
        }
    }
    memset(pool, 0, POOL_MIN);
    if (!cdma_gate_is_on()) {
        if (!gate) {
            fprintf(stderr, "k48nand: DMA: the CDMA clock gate is off (PMGR 0x%08x = 0x%08x): `k48dma gate` "
                    "turns it on\n", PMGR_PA + GATE_CDMA, mmio_rd(-1, 0, GATE_CDMA));
            return -1;
        }
        if (cdma_gate_on())
            return -1;
    }
    for (int ch = 5; ch <= 8; ch++)
        if (chan_clocked(ch) && (chan_rd(ch, C_CSR) & CSR_STATE) == CSR_RUNNING) {
            fprintf(stderr, "k48nand: DMA: channel %d is running (CSR 0x%08x, %u bytes left): somebody else's, "
                    "or a killed k48nand's -- `k48dma stop` ends it\n", ch, chan_rd(ch, C_CSR), chan_rd(ch, C_DBR));
            return -1;
        }
    dma_ready = 1;
#ifndef K48DMA_FAKE
    atexit(dma_atexit);
    /* every signal that ends the process and has no handler of the program's */
    static const int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        struct sigaction sa;
        if (!sigaction(sigs[i], NULL, &sa) && sa.sa_handler == SIG_DFL)
            signal(sigs[i], dma_fatal);
    }
#endif
    return 0;
}

/* K48NAND_DMA=1 in the environment: looked at once, by the first page read */
static void dma_env(void)
{
    static int looked;
    const char *e;
    if (looked)
        return;
    looked = 1;
    e = getenv("K48NAND_DMA");
    if (e && !strcmp(e, "1") && !dma_gave_up) {
        if (k48dma_setup(1) == 0)
            dma_mode = 1;
        else
            dma_give_up("setup failed");
    }
}

/* ---- one page ------------------------------------------------------------------- */

static int chan_start(int ch, uint32_t dcr, uint32_t dar, uint32_t dbr, uint32_t chain, int ctx)
{
    uint32_t c = (uint32_t)ch << 12, csr;
    if (dma_tx_bus >= 0 ? tx_chain_check(dma_tx_bus, dma_tx_slot, ch == CH_META(dma_tx_bus), ctx != 0) : chain_check(chain, dbr))
        return -1;
    cdma_wr(0, c | C_CSR, CSR_STOP);
    /* An earlier transfer was cut short: clearing its error makes the channel
     * run on with it, so the stop comes after. */
    for (int n = 0; (csr = chan_rd(ch, C_CSR)) & CSR_ERROR || (csr & CSR_STATE) == CSR_RUNNING; n++) {
        if (n == 1000)
            return -1;
        if (csr & CSR_ERROR)
            cdma_wr(0, c | C_CSR, CSR_ERROR);
        cdma_wr(0, c | C_CSR, CSR_STOP);
    }
    if (csr & CSR_DONE)
        cdma_wr(0, c | C_CSR, CSR_DONE);
    cdma_wr(0, c | C_DCR, dcr);
    cdma_wr(0, c | C_DAR, dar);
    cdma_wr(0, c | C_DBR, dbr);
    cdma_wr(0, c | C_CAR, pool_pa + chain);
    cdma_wr(0, c | C_CSR, CSR_START | (uint32_t)ctx << 8);
    return k48_dead ? -1 : 0;
}

/* The page whose transfer FMI_CTRL 3 has started on BUS goes to the pool, its
 * data through the AES filter when K has a key.  0: the engine has it. */
static int dma_page_start(int bus, const struct dma_key *k)
{
    const uint8_t *key = dma_key_bytes(k->dk);
    uint32_t base = PB(bus), o, page = G.c->page;
    uint8_t iv[16];

    if (!dma_mode || dma_ready != 1 || k48_dead || dma_fly[bus].on || bus < 0 || bus >= NBUS)
        return -1;
    if (!page || page > MAX_PAGE || (page & 0x3ff)) {
        dma_give_up("page size");
        return -1;
    }
    o = base + PB_CHAIN_D;
    if (key) {
        iv_for_poly(k->seed, iv_poly, iv);
        o = seg_put(o, CMD_IV, 0, 0, iv);
    }
    o = seg_put(o, CMD_DATA | CMD_LAST | (key ? CMD_AES | CMD_AES_FIRST : 0), base + PB_DATA, page, NULL);
    seg_put(o, 0, 0, 0, NULL);
    o = seg_put(base + PB_CHAIN_M, CMD_DATA | CMD_LAST, base + PB_META, META_BYTES, NULL);
    seg_put(o, 0, 0, 0, NULL);
    pool_sync();
    if (chain_check(base + PB_CHAIN_D, page) || chain_check(base + PB_CHAIN_M, META_BYTES)) {
        dma_give_up("a command chain read back from the pool is not the one written");
        return -1;
    }
    if (chan_clock_on(CH_DATA(bus)) || chan_clock_on(CH_META(bus))) {
        dma_give_up("a channel's clock does not come on");
        return -1;
    }
    if (key) {
        uint32_t f = (uint32_t)CTX_FMI(bus) << 12;
        for (int i = 3; i >= 0; i--)
            cdma_wr(1, f | (F_KEY + 4 * i), le32(key + 4 * i));
        cdma_wr(1, f | F_CSR, (uint32_t)CH_DATA(bus) << 8 | FILT_CBC | FILT_KEY);
    }
    if (chan_start(CH_DATA(bus), DCR_DATA(bus), FMI_PA(bus) + FMI_DATA, page, base + PB_CHAIN_D,
                   key ? CTX_FMI(bus) : 0) ||
        chan_start(CH_META(bus), DCR_META(bus), FMI_PA(bus) + FMI_META, META_BYTES, base + PB_CHAIN_M, 0)) {
        dma_give_up("channel start");
        return -1;
    }
    dma_fly[bus].on = 1;
    dma_fly[bus].k = key ? *k : (struct dma_key){ NULL, 0 };
    return 0;
}

/* a channel has moved everything: complete or no longer running, no error,
 * nothing left (the IOP's interrupt handler: bit 19, then DBR) */
static int chan_done(int ch, uint32_t us)
{
    uint64_t t0 = 0;
    uint32_t csr;
    while (((csr = chan_rd(ch, C_CSR)) & CSR_STATE) == CSR_RUNNING && !(csr & (CSR_ERROR | CSR_DONE)))
        if (!t0)
            t0 = now_us();
        else if (now_us() - t0 > us)
            break;
    if ((csr & CSR_ERROR) || (!(csr & CSR_DONE) && (csr & CSR_STATE) == CSR_RUNNING) || chan_rd(ch, C_DBR)) {
        fprintf(stderr, "k48nand: DMA: channel %d: CSR 0x%08x, %u bytes left, error state 0x%08x\n", ch, csr,
                chan_rd(ch, C_DBR), chan_rd(ch, C_ERR));
        return -1;
    }
    if (csr & CSR_DONE)
        cdma_wr(0, (uint32_t)ch << 12 | C_CSR, CSR_DONE);
    return 0;
}

/* ---- what k48nand.c calls -------------------------------------------------------- */

/* Until the next call, read_page's caller takes the page decrypted with DK
 * (DK_USER or DK_META) and the IV of SEED; NULL: as stored. */
static void k48dma_want(const uint32_t *dk, uint32_t seed)
{
    dma_cur.dk = dma_key_bytes(dk) ? dk : NULL;
    dma_cur.seed = seed;
}

/* the same for the page read_ahead has armed on BUS */
static void k48dma_want_ahead(int bus, int ce, uint32_t row, const uint32_t *dk, uint32_t seed)
{
    if (bus < 0 || bus >= NBUS)
        return;
    dma_await[bus].on = dma_key_bytes(dk) != NULL;
    dma_await[bus].ce = ce;
    dma_await[bus].row = row;
    dma_await[bus].k = (struct dma_key){ dk, seed };
}

static void k48dma_untag(void)
{
    dma_tag.p = NULL;
}

/* 1 when DATA, the last page read, is already decrypted with exactly this key
 * and IV.  The mark is gone after the call. */
static int k48dma_take(const uint8_t *data, const uint32_t *dk, uint32_t seed)
{
    struct dma_key k = { dk, seed };
    int r = dma_tag.p && dma_tag.p == data && dma_key_eq(&dma_tag.k, &k);
    dma_tag.p = NULL;
    return r;
}

/* The transfer of (CE, ROW), which FMI_CTRL 3 has started on BUS, handed to
 * the engine.  AHEAD: the page was armed ahead and its reader has not called
 * yet.  0: the engine has it (it may have had it already). */
static int k48dma_begin(int bus, int ce, uint32_t row, int ahead)
{
    struct dma_key k = dma_cur;
    if (dma_fly[bus].on)
        return 0;
    dma_env();
    if (!dma_mode)
        return -1;
    if (ahead) {
        k = (struct dma_key){ NULL, 0 };
        if (dma_await[bus].on && dma_await[bus].ce == ce && dma_await[bus].row == row)
            k = dma_await[bus].k;
    }
    dma_await[bus].on = 0;
    return dma_page_start(bus, &k);
}

/* The transfer FMI_CTRL 3 has started on BUS, with K; the read pipeline's
 * start.  -1: no engine, and the FIFO is untouched. */
static int k48dma_start(int bus, const struct dma_key *k)
{
    dma_env();
    return dma_mode ? dma_page_start(bus, k) : -1;
}

/* Without waiting: 1 when the page on BUS has all arrived (k48dma_end then
 * returns at once), 0 while it moves, -1 when the engine has none.  With
 * k48dma_begin and k48dma_end this is the start / poll / finish of a bus: the
 * caller is free between them, and both buses move at once. */
static int k48dma_poll(int bus)
{
    uint32_t d, m;
    if (bus < 0 || bus >= NBUS || !dma_fly[bus].on)
        return -1;
    if (!(RAW(bus, B_FMI, FMI_INTPND) & 2))
        return 0;
    d = chan_rd(CH_DATA(bus), C_CSR);
    m = chan_rd(CH_META(bus), C_CSR);
    return ((d & (CSR_DONE | CSR_ERROR)) || (d & CSR_STATE) != CSR_RUNNING) &&
           ((m & (CSR_DONE | CSR_ERROR)) || (m & CSR_STATE) != CSR_RUNNING);
}

/* LEN, a multiple of 64, from the uncached pool: 64 bytes a load, where memcpy's
 * word loads cost a bus access each */
static void pool_copy(uint8_t *d, const uint8_t *s, uint32_t len)
{
    cpu_work(copy);
#if defined(K48NAND_NEON) && defined(__arm__)
    for (; len; len -= 64)
        __asm__ volatile("vldmia %0!, {d0-d7}\n\tvstmia %1!, {d0-d7}" : "+r"(s), "+r"(d) : :
                         "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "memory");
#else
    memcpy(d, s, len);
#endif
}

/* The engine's page into DATA and META: decrypted when the caller asked for
 * that (k48dma_want), else as stored, whatever the engine was told.  -1: the
 * engine failed and is off; the page must be read again. */
static int k48dma_end(int bus, uint8_t *data, uint8_t *meta)
{
    struct dma_key k;
    uint32_t page = G.c->page;
    if (!dma_fly[bus].on)
        return -1;
    k = dma_fly[bus].k;
    if (wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000) || chan_done(CH_DATA(bus), 10000) ||
        chan_done(CH_META(bus), 10000)) {
        for (int c = CH_DATA(bus); c <= CH_META(bus); c++)
            fprintf(stderr, "k48nand: DMA: FMI%d channel %d: CSR 0x%08x DBR %u MAR 0x%08x CAR 0x%08x ERR 0x%08x CMD 0x%08x\n", bus, c,
                    chan_rd(c, C_CSR), chan_rd(c, C_DBR), chan_rd(c, C_MAR), chan_rd(c, C_CAR), chan_rd(c, C_ERR), chan_rd(c, C_CMD + 4));
        dma_give_up("a page transfer did not complete");
        return -1;
    }
    dma_fly[bus].on = 0;
    pool_copy(data, pool + PB(bus) + PB_DATA, page);
    memcpy(meta, pool + PB(bus) + PB_META, META_BYTES);
    dma_pages++;
    if (k.dk && dma_key_eq(&k, &dma_cur)) {
        dma_tag.p = data;
        dma_tag.k = k;
        dma_decrypted++;
    } else if (k.dk) {          /* decrypted for a reader that did not come: back to what is stored */
        aes_cbc_encrypt_p(dma_key_bytes(k.dk), k.seed, iv_poly, data, data, page);
        dma_reencrypted++;
    }
    return 0;
}

/* the mark k48dma_end left, kept across the PIO read that verifies the page */
static const uint8_t *dma_tag_ptr(void)
{
    return dma_tag.p;
}

static void dma_tag_set(const uint8_t *p)
{
    dma_tag.p = p;
}

/* 1 while the pages the engine delivers on BUS are still read again by PIO */
static int k48dma_verify_due(int bus)
{
    return dma_verify_left[bus] > 0;
}

/* DATA and META came from the engine, VDATA and VMETA from a PIO read of the
 * same page, SAME_ECC tells whether the two reads' ECC results agree.  A
 * difference switches the engine off and gives the caller the PIO page, as
 * stored. */
static void k48dma_verify(int bus, uint8_t *data, uint8_t *meta, const uint8_t *vdata, const uint8_t *vmeta,
                          int same_ecc)
{
    static uint8_t ref[MAX_PAGE];
    uint32_t page = G.c->page;
    int dec = dma_tag.p == data;
    if (dec)
        aes_cbc_decrypt_p(dma_key_bytes(dma_tag.k.dk), dma_tag.k.seed, iv_poly, vdata, ref, page);
    else
        memcpy(ref, vdata, page);
    if (same_ecc && !memcmp(ref, data, page) && !memcmp(vmeta, meta, META_BYTES)) {
        dma_verify_left[bus]--;
        dma_verified++;
        return;
    }
    fprintf(stderr, "k48nand: DMA: FMI%d: a page differs from its PIO read (%s%s%s)\n", bus,
            memcmp(ref, data, page) ? "data " : "", memcmp(vmeta, meta, META_BYTES) ? "metadata " : "",
            same_ecc ? "" : "ECC results");
    memcpy(data, vdata, page);
    memcpy(meta, vmeta, META_BYTES);
    dma_tag.p = NULL;
    dma_give_up("verification against PIO failed");
}

/* ---- page loads: memory -> FIFO, for k48nandw.c --------------------------------- */

static void k48dma_tx_off(const char *why)
{
    if (dma_tx_mode)
        fprintf(stderr, "k48nand: DMA: %s -- pages are loaded by PIO from here on\n", why);
    dma_tx_mode = 0;
}

/* 1 when a page load may use the engine now */
static int k48dma_tx_ok(void)
{
    if (!dma_tx_mode)
        return 0;
    dma_env();
    if (!dma_mode || dma_ready != 1 || k48_dead)
        return 0;
    if (!dma_tx_ready) {
        dma_tx_ready = -1;
        if (pool_size >= POOL_TX_MIN) {
            memset(pool + POOL_MIN, 0, POOL_TX_MIN - POOL_MIN);
            for (uint32_t o = POOL_MIN; o < POOL_TX_MIN; o += 0x1000)
                pool_put32(o + 0xffc, 0x6b343864u ^ o);
            pool_sync();
            dma_tx_ready = 1;
            for (uint32_t o = POOL_MIN; o < POOL_TX_MIN; o += 0x1000)
                if (pool_get32(o + 0xffc) != (0x6b343864u ^ o))
                    dma_tx_ready = -1;
        }
        if (dma_tx_ready < 0)
            k48dma_tx_off("the pool has no room for page loads");
    }
    return dma_tx_ready == 1;
}

/* DATA (a page), META and their chains into SLOT (0 or 1) of BUS, which no load is using:
 * k48dma_tx_start sends them, encrypted when K has a key.  Neither is looked at after the
 * call.  0, or -1: no engine. */
static int k48dma_tx_fill(int bus, int slot, const struct dma_key *k, const uint8_t *data, const uint8_t *meta)
{
    const uint8_t *key = dma_key_bytes(k->dk);
    uint32_t base = PTX(bus, slot & 1), o = base + PB_CHAIN_D, page = G.c->page;
    uint8_t iv[16];
    if (bus < 0 || bus >= NBUS || !k48dma_tx_ok())
        return -1;
    if (page > 0x3000 || (page & 63)) {
        k48dma_tx_off("page size");
        return -1;
    }
    pool_copy(pool + base + PB_DATA, data, page);
    memcpy(pool + base + PB_META, meta, META_BYTES);
    if (key) {
        iv_for_poly(k->seed, iv_poly, iv);
        o = seg_put(o, CMD_IV, 0, 0, iv);
    }
    o = seg_put(o, CMD_DATA | CMD_LAST | (key ? CMD_AES | CMD_AES_FIRST : 0), base + PB_DATA, page, NULL);
    seg_put(o, 0, 0, 0, NULL);
    o = seg_put(base + PB_CHAIN_M, CMD_DATA | CMD_LAST, base + PB_META, META_BYTES, NULL);
    seg_put(o, 0, 0, 0, NULL);
    return 0;
}

/* what k48dma_tx_fill put into SLOT, with the same K, to the FIFOs of BUS as soon as its
 * FMI takes it.  0: the engine has it; -1: it does not, and is off when it was tried: the
 * FIFOs may hold a part, and need a block reset. */
static int k48dma_tx_start(int bus, int slot, const struct dma_key *k)
{
    const uint8_t *key = dma_key_bytes(k->dk);
    uint32_t base = PTX(bus, slot & 1), page = G.c->page;
    int r;
    if (bus < 0 || bus >= NBUS || dma_fly[bus].on || !k48dma_tx_ok())
        return -1;
    pool_sync();
    if (chan_clock_on(CH_DATA(bus)) || chan_clock_on(CH_META(bus))) {
        dma_give_up("a channel's clock does not come on");
        return -1;
    }
    dma_tx_bus = bus;
    dma_tx_slot = slot & 1;
    if (key) {
        uint32_t f = (uint32_t)CTX_FMI(bus) << 12;
        for (int i = 3; i >= 0; i--)
            cdma_wr(1, f | (F_KEY + 4 * i), le32(key + 4 * i));
        cdma_wr(1, f | F_CSR, (uint32_t)CH_DATA(bus) << 8 | FILT_CBC | FILT_ENCRYPT | FILT_KEY);
    }
    r = chan_start(CH_DATA(bus), DCR_DATA(bus) | DCR_OUT, FMI_PA(bus) + FMI_DATA, page, base + PB_CHAIN_D,
                   key ? CTX_FMI(bus) : 0) ||
        chan_start(CH_META(bus), DCR_META(bus) | DCR_OUT, FMI_PA(bus) + FMI_META, META_BYTES, base + PB_CHAIN_M, 0);
    dma_tx_bus = -1;
    if (r) {
        dma_give_up("channel start for a page load");
        return -1;
    }
    dma_fly[bus].on = 1;
    dma_fly[bus].k = (struct dma_key){ NULL, 0 };
    return 0;
}

/* The load on BUS, of which k48dma_poll has said 1: both channels empty and without an
 * error.  -1: it is not whole (the engine is off), and no 10h may follow. */
static int k48dma_tx_end(int bus)
{
    if (!dma_fly[bus].on)
        return -1;
    if (chan_done(CH_DATA(bus), 1000) || chan_done(CH_META(bus), 1000)) {
        dma_give_up("a page load did not complete");
        return -1;
    }
    dma_fly[bus].on = 0;
    return 0;
}

/* the transfer on BUS, if any, is abandoned: the engine lets go of the FIFO */
static void k48dma_cancel(int bus)
{
    dma_await[bus].on = 0;
    if (!dma_fly[bus].on)
        return;
    dma_fly[bus].on = 0;
    if (chan_stop(CH_DATA(bus)) | chan_stop(CH_META(bus)))
        dma_give_up("a channel did not stop");
}

#endif /* K48DMA */
