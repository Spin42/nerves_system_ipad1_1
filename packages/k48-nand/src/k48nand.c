// SPDX-License-Identifier: GPL-2.0-only
/*
 * k48nand -- READ-ONLY access to the iPad 1's raw NAND (K48AP, Apple A4,
 * S5L8930X) from Linux userspace through /dev/mem, by PIO, up to iOS 5's
 * VSVFL, YAFTL and LwVM layers.
 *
 * Adapted from Project Cascadia's K93 raw-NAND tools, k93nand.c and
 * k93iosnand.c (github.com/rzxvx/Project-Cascadia, pull request #45, by
 * Simone99; GPL-2.0).  The A4 differences -- PMGR gates, ECC configuration,
 * the 0x1a8 ECC status clear, the transfer-done interrupt enable -- follow
 * the iDroid Project's H2FMI driver (iDroid kernel
 * drivers/block/apple/h2fmi.c, Copyright (c) 2011 Richard Ian Taylor,
 * GPL-2.0).  The chip, board and timing rows are facts taken from
 * openiBoot's plat-a4/h2fmi.c (CONFIG_IPAD_1G); no openiBoot code is used.
 * docs/NAND.md has the addresses and the reasoning.
 *
 *   k48nand selftest                no hardware: whitening table, IVs (both LFSR
 *                                   constants), AES, Micron page format, BTOC count
 *   k48nand geom [ID [CEMAP]]       no hardware: geometry and board row for a chip
 *                                   ID (default 2c680446 0x505, this unit)
 *   k48nand regs                    PMGR gates + FMI/FMC/ECC registers (never a FIFO)
 *   k48nand init                    gates on, block reset, IF_CTRL (iBoot's if set,
 *                                   else 0xffff), interrupts off
 *   k48nand flash                   raw NAND or PPN, told before any other command
 *   k48nand id                      RESET + READ ID on CE0-7 of each bus, ce-bitmap,
 *                                   chip and board rows; saves the state file
 *   k48nand sig [-a]                special pages (NANDDRIVERSIGN ...) at the top of
 *                                   virtual CE 0: page 0 of each block, -a all pages;
 *                                   tells which IV constant decrypts them
 *   k48nand read BUS CE PAGE [-s] [-k auto|none|meta|user:LPN] [-o F] [-O F]
 *   k48nand raw BUS CE PAGE [FILE]  ECC off: data + spare as stored
 *   k48nand scan BUS CE FIRST N [-1|-s] [-v]   metadata of every page
 *   k48nand vfl                     VSVFL context of each virtual CE; IV constant vote
 *   k48nand map                     YAFTL map rebuilt from the BTOCs, summary
 *   k48nand parts                   LwVM partitions
 *   k48nand lpn LPN [N] [-o FILE]   N decrypted logical pages (hexdump, or to FILE)
 *   k48nand pdump NAME FILE [MB]    an LwVM partition (or its first MB) to FILE
 *
 * PAGE is the CE-relative row address or BLOCK:PAGE.  Global options before the
 * command: -q quiet, -v trace register reads too, -W leave metadata whitened,
 * -I 0x80000061|0x80000001 the IV LFSR constant (default 0x80000061; without -I
 * `vfl` and the FTL commands switch to the other one when only it decrypts the
 * VSVFL contexts), -T N|t1 the ECC flag threshold for reads (default 15, as
 * iDroid and openiBoot read; t1 = correctable bits + 1, their write value).
 * K48NAND_SEQ=0 in the environment: LwVM partition reads without the read
 * pipeline (one block reset and one armed page per bus, as before it).
 *
 * READ ONLY, structurally:
 *  - every register write goes through wr() or pmgr_wr(), whose allowlists hold
 *    only what a read needs; FMC_CMD takes RESET (FF), READ ID (90), READ STATUS
 *    (70), READ (00 + 30) and the bare 00 after a status read -- nothing else;
 *  - FMI_CTRL only ever gets 3 (NAND -> FIFO) or 6 (stop);
 *  - nothing is ever written to the data or metadata FIFO;
 *  - PMGR writes go to the four FMI/BCH gate registers only;
 *  - one process per bus (flock); a CE outside the ce-bitmap is never addressed;
 *  - the tool refuses to run unless the device tree says apple,k48ap and no
 *    kernel driver has claimed the FMI windows in /proc/iomem.
 *
 * Build: tools/nand/build (static ARMv7 binary in tools/nand/out/).
 *
 * The same file is the core of the kernel driver (drivers/block/apple-h2fmi.c
 * defines K48NAND_KERNEL and includes it): the hardware sequences, AES,
 * VSVFL, YAFTL and LwVM are shared; the command-line parts are left out there,
 * and k48env-kernel.h supplies what libc supplies here.
 */
#ifdef K48NAND_KERNEL
#include "k48env-kernel.h"
#else
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

/* ---- hardware ------------------------------------------------------------ */

#define NBUS            2
#define NCE_BUS         8
#define PMGR_PA         0xbf101000u     /* PMGR + 0x1000; gate n at 0xbf101010 + 4n */
#define FMI_PA(b)       (0x81200000u + (b) * 0x100000u)

enum { B_FMI, B_FMC, B_ECC, NBLK };
static const uint32_t BLK_OFF[NBLK] = { 0x00000, 0x40000, 0x80000 };
static const char *const BLK_NAME[NBLK] = { "FMI", "FMC", "ECC" };

/* FMI: transfers and FIFOs */
#define FMI_CFG         0x00    /* (ecc_bits << 3) | 5 for a page, 5 raw 1 KB, 0 short */
#define FMI_CTRL        0x04    /* 3 = start transfer NAND -> FIFO, 6 = stop/reset */
#define FMI_STAT        0x08
#define FMI_INTPND      0x0c    /* W1C: bit 1 transfer done, bit 8 FMC event */
#define FMI_INTEN       0x10
#define FMI_DATA        0x14    /* data FIFO */
#define FMI_META        0x18    /* metadata FIFO, byte reads */
#define FMI_DBG0        0x1c    /* bits 3-4: data waiting */
#define FMI_DATSIZ      0x34    /* sectors | bytes << 8 | meta << 19 | meta << 25 */

/* FMC: the NAND bus */
#define FMC_ON          0x00    /* 1 = SDR */
#define FMC_IFCTRL      0x08    /* timing; bit 20 cleared before a status poll */
#define FMC_CECTRL      0x0c    /* 1 << ce */
#define FMC_RWCTRL      0x10
#define FMC_CMD         0x14    /* cmd1 | cmd2 << 8 */
#define FMC_ADDR0       0x18
#define FMC_ADDR1       0x1c
#define FMC_ANUM        0x20    /* address bytes - 1 */
#define FMC_DNUM        0x24
#define FMC_INTMASK     0x40
#define FMC_FSTATUS     0x44    /* W1C */
#define FMC_NSTATUS     0x48    /* last NAND status byte */
#define FMC_RBBCFG      0x4c    /* status poll: mask | value << 8 */

/* ECC (BCH) block, names from iDroid's regs-h2fmi.h */
#define ECC_CFG         0x08    /* A4: (flag threshold & 0x1f) << 8 | 0x20000 */
#define ECC_RESULT      0x0c    /* read: next sector's result; write 1: clear them */
#define ECC_PND         0x10    /* bits 16-20 most bits corrected, bit 3 flag; W1C */
#define ECC_MASK        0x14

#define GATE_FMI(b)     (0xacu + (b) * 8u)      /* gates 0x27, 0x29 */
#define GATE_BCH(b)     (0xb0u + (b) * 8u)      /* gates 0x28, 0x2a */

#define META_BYTES      10
#define SECTOR          1024
#define MAX_PAGE        8192
#define MAX_SPARE       640

#if !defined(K48NAND_HOST) && !defined(K48NAND_KERNEL)
static volatile uint32_t *pmgr;
static volatile uint32_t *regs[NBUS][NBLK];
#endif
#ifdef K48NAND_KERNEL
static int trace;               /* the kernel driver is quiet */
#else
static int trace = 1;           /* 1: writes, 2: reads too, 0: quiet */
#endif
/* Set when an allowlist refused a write: nothing else reaches the controller.
 * (The command-line tool exits instead.) */
static int k48_dead;
static int unwhiten = 1;
static uint32_t timing[NBUS];   /* IF_CTRL to restore after a block reset */

/* The writer's programs started and not yet waited for, one bit per bus (k48nandw.c,
 * prog_begin); bus_settle() waits for the one on BUS, so that nothing else reaches a bus
 * whose chip is programming.  Always 0 and NULL in the reader. */
static unsigned bus_running;
static void (*bus_settle)(int bus);

static void settle(int bus)
{
    if (bus_running & 1u << bus && bus_settle)
        bus_settle(bus);
}

#define POLY_A          0x80000061u     /* openiBoot, Cascadia, iphone-dataprotection */
#define POLY_B          0x80000001u     /* iDroid h2fmi_aes_gen_iv */
static uint32_t iv_poly = POLY_A;
static int iv_poly_forced;
static int ecc_thr = 15;        /* < 0: correctable bits + 1 */

/* The only three ways this file touches a register.  K48NAND_HOST (the host
 * test build) and K48NAND_KERNEL (the driver) supply them. */
#if !defined(K48NAND_HOST) && !defined(K48NAND_KERNEL)
static inline uint32_t mmio_rd(int bus, int blk, uint32_t off)
{
    return bus < 0 ? pmgr[off / 4] : regs[bus][blk][off / 4];
}

static inline void mmio_wr(int bus, int blk, uint32_t off, uint32_t v)
{
    if (bus < 0)
        pmgr[off / 4] = v;
    else
        regs[bus][blk][off / 4] = v;
}

static inline uint8_t mmio_rd8(int bus, int blk, uint32_t off)
{
    return ((volatile uint8_t *)regs[bus][blk])[off];
}
#else
uint32_t mmio_rd(int bus, int blk, uint32_t off);
void mmio_wr(int bus, int blk, uint32_t off, uint32_t v);
uint8_t mmio_rd8(int bus, int blk, uint32_t off);
#endif
#define RAW(b, k, o)    mmio_rd(b, k, o)

/* a page's worth of CPU work, for the clock of a host test that defines it */
#ifndef cpu_work
#define cpu_work(what)  ((void)0)
#endif

/* ---- register access, where the allowlists live ---------------------------- */

static const char *reg_name(int blk, uint32_t off)
{
    static const char *const fmi[] = { "CFG", "CTRL", "STAT", "INTPND", "INT_EN", "DATA", "META", "DBG0" };
    static const char *const fmc[] = { "ON", "?", "IFCTRL", "CECTRL", "RWCTRL", "CMD", "ADDR0", "ADDR1", "ANUM", "DNUM" };
    if (blk == B_FMI && off < 0x20)
        return fmi[off / 4];
    if (blk == B_FMI && off == FMI_DATSIZ)
        return "DATSIZ";
    if (blk == B_FMC && off < 0x28)
        return fmc[off / 4];
    if (blk == B_FMC)
        switch (off) {
        case FMC_INTMASK: return "INTMASK";
        case FMC_FSTATUS: return "FSTATUS";
        case FMC_NSTATUS: return "NSTATUS";
        case FMC_RBBCFG: return "RBB_CFG";
        }
    if (blk == B_ECC)
        switch (off) {
        case ECC_CFG: return "CFG";
        case ECC_RESULT: return "RESULT";
        case ECC_PND: return "PND";
        case ECC_MASK: return "MASK";
        }
    return "";
}

/* A broken invariant: the tool exits; the driver stops using the controller
 * (k48_dead) and every later operation fails. */
static void die(const char *msg)
{
    fprintf(stderr, "k48nand: %s\n", msg);
#ifdef K48NAND_KERNEL
    k48_dead = 1;
    WARN_ON_ONCE(1);
#else
    exit(2);
#endif
}

/* The only NAND opcodes this file can put on the bus (FMC_CMD = cmd1 | cmd2 << 8). */
static const uint32_t NAND_CMDS[] = {
    0x00ff,     /* RESET */
    0x0090,     /* READ ID */
    0x0070,     /* READ STATUS */
    0x3000,     /* READ: 00h, 5 address cycles, 30h */
    0x0000,     /* 00h: back to data output after 70h */
};

static int wr_allowed(int blk, uint32_t off, uint32_t v)
{
    switch (blk) {
    case B_FMI:
        switch (off) {
        case FMI_CFG:    return v < 0x100;
        case FMI_CTRL:   return v == 3 || v == 6;
        case FMI_INTPND: return 1;                      /* W1C */
        case FMI_INTEN:  return v == 0 || v == 2 || v == 0x100;
        case FMI_DATSIZ: return 1;
        }
        return 0;                                       /* FIFOs included */
    case B_FMC:
        switch (off) {
        case FMC_ON:      return v == 1;
        case FMC_IFCTRL:  return v < 0x400000;
        case FMC_CECTRL:  return v < 0x100;
        case FMC_RWCTRL:  return v == 0 || v == 1 || v == 9 || v == 0xb || v == 0x50;
        case FMC_CMD:
            for (size_t i = 0; i < sizeof(NAND_CMDS) / sizeof(NAND_CMDS[0]); i++)
                if (NAND_CMDS[i] == v)
                    return 1;
            return 0;
        case FMC_ADDR0: case FMC_ADDR1: case FMC_ANUM: case FMC_DNUM:
            return 1;
        case FMC_INTMASK: return v == 0 || v == 0x20;
        case FMC_FSTATUS: return 1;                     /* W1C */
        case FMC_RBBCFG:  return v == 0x4040;
        }
        return 0;
    case B_ECC:
        switch (off) {
        case ECC_CFG:    return !(v & ~0x21f00u);
        case ECC_RESULT: return v == 1;
        case ECC_PND:    return 1;                      /* W1C */
        case ECC_MASK:   return v == 0;
        }
        return 0;
    }
    return 0;
}

static void wr(int bus, int blk, uint32_t off, uint32_t v)
{
    if (bus < 0 || bus >= NBUS || blk < 0 || blk >= NBLK || !wr_allowed(blk, off, v)) {
        fprintf(stderr, "k48nand: refusing %s%d+0x%02x (%s) <- 0x%08x: not on the read-only list\n",
                blk >= 0 && blk < NBLK ? BLK_NAME[blk] : "?", bus, off, reg_name(blk, off), v);
        die("register write outside the read-only allowlist");
        return;
    }
    if (k48_dead)
        return;
    if (trace)
        printf("    W %s%d+0x%02x %-7s <- 0x%08x\n", BLK_NAME[blk], bus, off, reg_name(blk, off), v);
    mmio_wr(bus, blk, off, v);
}

static uint32_t rd(int bus, int blk, uint32_t off)
{
    uint32_t v;
    if ((blk == B_FMI && (off == FMI_DATA || off == FMI_META)) || (blk == B_ECC && off == ECC_RESULT)) {
        die("internal: FIFO registers are only read by the FIFO helpers");
        return 0;
    }
    v = mmio_rd(bus, blk, off);
    if (trace > 1)
        printf("    R %s%d+0x%02x %-7s -> 0x%08x\n", BLK_NAME[blk], bus, off, reg_name(blk, off), v);
    return v;
}

static uint32_t pmgr_rd(uint32_t off)
{
    return mmio_rd(-1, 0, off);
}

static void pmgr_wr(uint32_t off, uint32_t v)
{
    if (off != GATE_FMI(0) && off != GATE_BCH(0) && off != GATE_FMI(1) && off != GATE_BCH(1)) {
        die("internal: PMGR write outside the four FMI/BCH gate registers");
        return;
    }
    if (k48_dead)
        return;
    if (trace)
        printf("    W PMGR 0x%08x       <- 0x%08x\n", PMGR_PA + off, v);
    mmio_wr(-1, 0, off, v);
}

#ifndef K48NAND_KERNEL
static const char *state_dir(void)
{
    const char *d = getenv("K48NAND_DIR");
    struct stat st;
    if (d && *d)
        return d;
    if (!stat("/run/k48nand", &st) && S_ISDIR(st.st_mode))
        return "/run/k48nand";
    return "/tmp";
}

static const char *state_file(void)
{
    static char name[300];
    snprintf(name, sizeof(name), "%s/k48nand.state", state_dir());
    return name;
}

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000ull + ts.tv_nsec / 1000;
}

/* milliseconds since T0, for messages */
static unsigned ms_since(uint64_t t0)
{
    return (unsigned)((now_us() - t0) / 1000);
}

static void sleep_ms(unsigned ms)
{
    usleep(ms * 1000);
}
#endif

/* poll (reg & mask) == want, then write want back (W1C), on a timeout too.
 * The clock is read only once the first look has failed: reading it is a
 * system call here (2 us), and a page has 128 FIFO waits. */
static int wait_bits(int bus, int blk, uint32_t off, uint32_t mask, uint32_t want, uint32_t us)
{
    uint64_t t0 = 0;
    uint32_t v;
    int r = 0;
    while (((v = RAW(bus, blk, off)) & mask) != want)
        if (!t0)
            t0 = now_us();
        else if (now_us() - t0 > us) {
            fprintf(stderr, "k48nand: timeout: %s%d+0x%02x %s = 0x%08x, waiting for 0x%x/0x%x\n",
                    BLK_NAME[blk], bus, off, reg_name(blk, off), v, mask, want);
            r = -1;
            break;
        }
    if (trace)
        printf("    . %s%d+0x%02x %-7s == 0x%08x (wanted 0x%x/0x%x)%s\n", BLK_NAME[blk], bus, off,
               reg_name(blk, off), v, mask, want, r ? " TIMEOUT" : "");
    wr(bus, blk, off & ~3u, want);
    return r;
}

/* FMI_DBG0 bits 3-4: data waiting in the FIFO (h2fmi_wait_dma_task_pending) */
static int wait_fifo(int bus)
{
    uint64_t t0 = 0;
    while (!(RAW(bus, B_FMI, FMI_DBG0) & 0x18))
        if (!t0)
            t0 = now_us();
        else if (now_us() - t0 > 100000) {
            fprintf(stderr, "k48nand: FIFO timeout: FMI%d DBG0 0x%08x INTPND 0x%08x STAT 0x%08x\n", bus,
                    RAW(bus, B_FMI, FMI_DBG0), RAW(bus, B_FMI, FMI_INTPND), RAW(bus, B_FMI, FMI_STAT));
            return -1;
        }
    return 0;
}

static uint32_t fifo_word(int bus)
{
    return RAW(bus, B_FMI, FMI_DATA);
}

static uint8_t meta_byte(int bus)
{
    return mmio_rd8(bus, B_FMI, FMI_META);
}

static uint32_t ecc_result(int bus)
{
    return RAW(bus, B_ECC, ECC_RESULT);
}

/* ---- setup ------------------------------------------------------------------ */

#ifndef K48NAND_KERNEL
static void *map_page(int fd, uint32_t pa)
{
    void *p = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, pa);
    if (p == MAP_FAILED) {
        perror("mmap /dev/mem");
        exit(1);
    }
    return p;
}

/* compatible is a list of NUL-terminated strings; any of them may be the board */
static int compatible_has(const char *buf, size_t n, const char *want)
{
    for (size_t o = 0; o < n; o += strlen(buf + o) + 1)
        if (!strcmp(buf + o, want))
            return 1;
    return 0;
}

static void board_check(void)
{
    char buf[512];
    int fd = open("/proc/device-tree/compatible", O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
    if (fd >= 0)
        close(fd);
    if (n <= 0) {
        fprintf(stderr, "k48nand: cannot read /proc/device-tree/compatible -- not running blind\n");
        exit(1);
    }
    buf[n] = 0;
    if (!compatible_has(buf, n, "apple,k48ap")) {
        fprintf(stderr, "k48nand: this is %s, not the iPad 1 (apple,k48ap); refusing\n", buf);
        exit(1);
    }
}

/* A kernel driver that owns the H2FMI must not have this tool interleave with it:
 * refuse when any /proc/iomem entry overlaps an FMI/FMC/ECC window. */
static void iomem_check(void)
{
    char line[256];
    int seen = 0, real = 0;
    FILE *f = fopen("/proc/iomem", "r");
    if (!f) {
        perror("/proc/iomem");
        exit(1);
    }
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        if (sscanf(line, " %llx-%llx", &a, &b) != 2)
            continue;
        seen++;
        real |= a || b;
        for (int bus = 0; bus < NBUS; bus++)
            for (int k = 0; k < NBLK; k++) {
                uint64_t lo = FMI_PA(bus) + BLK_OFF[k], hi = lo + 0xfff;
                if (a <= hi && b >= lo) {
                    fprintf(stderr, "k48nand: /proc/iomem: a driver holds %s%d (0x%08llx): %s"
                            "refusing to touch the controller under it\n", BLK_NAME[k], bus,
                            (unsigned long long)lo, line);
                    exit(1);
                }
            }
    }
    fclose(f);
    if (!seen || !real) {
        fprintf(stderr, "k48nand: /proc/iomem shows no addresses (not root?): cannot rule out a NAND driver\n");
        exit(1);
    }
}

/*
 * A signal that ends the process in the middle of a command sequence leaves
 * the controller half-way through it: the next command then times out. The
 * usual terminating signals stay blocked while the controller is in use and
 * are let through only between operations (op_boundary). SIGKILL cannot be
 * held back: never kill -9 a running k48nand.
 */
static sigset_t held_sigs;

static void hold_signals(void)
{
    sigemptyset(&held_sigs);
    sigaddset(&held_sigs, SIGINT);
    sigaddset(&held_sigs, SIGTERM);
    sigaddset(&held_sigs, SIGHUP);
    sigaddset(&held_sigs, SIGQUIT);
    sigaddset(&held_sigs, SIGPIPE);
    sigprocmask(SIG_BLOCK, &held_sigs, NULL);
}

/* Called before each operation starts: a pending signal acts here, with the
 * previous operation complete.  Not while op_held is set: a run of page reads whose
 * caller lets signals through itself saves two system calls a page.  Nor while a program
 * runs on the other bus. */
static int op_held;

static void op_boundary(void)
{
    if (op_held || bus_running)
        return;
    sigprocmask(SIG_UNBLOCK, &held_sigs, NULL);
    sigprocmask(SIG_BLOCK, &held_sigs, NULL);
}

static void open_hw(void)
{
#ifndef K48NAND_HOST
    hold_signals();
    board_check();
    iomem_check();
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) {
        perror("/dev/mem");
        exit(1);
    }
    pmgr = map_page(fd, PMGR_PA);
    for (int b = 0; b < NBUS; b++)
        for (int k = 0; k < NBLK; k++)
            regs[b][k] = map_page(fd, FMI_PA(b) + BLK_OFF[k]);
#endif
}
#endif /* !K48NAND_KERNEL */

static int gates_on(int bus)
{
    uint32_t a = pmgr_rd(GATE_FMI(bus)), b = pmgr_rd(GATE_BCH(bus));
    return (a & 0xff) == 0xff && (b & 0xff) == 0xff;
}

#ifdef K48NAND_KERNEL
/* the driver holds the controller: its mutex serialises every operation */
static int lock_bus(int bus)
{
    return 1;
}
#else
static int lock_bus(int bus)
{
    static int held;
    char name[300];
    if (held & 1 << bus)
        return 1;
    snprintf(name, sizeof(name), "%s/k48nand-bus%d.lock", state_dir(), bus);
    int fd = open(name, O_RDWR | O_CREAT, 0644);
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB)) {
        fprintf(stderr, "k48nand: FMI%d is busy (another k48nand?): %s\n", bus,
                fd < 0 ? strerror(errno) : "locked");
        return 0;
    }
    held |= 1 << bus;
    return 1;       /* held until exit */
}
#endif

static int nand_read_id(int bus, int ce, uint8_t id[8]);
static void fmi_reset(int bus);

/*
 * The flash must be raw NAND before anything else is sent to it: the
 * controller's mode first (DDR, FMC_ON bit 2, is PPN's alone), then a READ ID
 * of CE0, where a raw part answers with its maker's code and PPN with 0x50.
 */
static int flash_ppn;

static int flash_is_raw(int bus)
{
#ifndef K48NAND_HOST
    static unsigned checked;
    uint32_t on;
    uint8_t id[8];

    if (checked & 1u << bus)
        return 1;
    on = RAW(bus, B_FMC, FMC_ON);
    if (on & 4) {
        fprintf(stderr, "k48nand: FMI%d runs DDR (FMC_ON 0x%x), a PPN setup: not this tool's flash.  "
                "Nothing was sent to it.\n", bus, on);
        flash_ppn = 1;
        return 0;
    }
    /* A finished page read leaves the bus set up for it (IF_CTRL bit 20
     * clear, ready/busy polling): the READ ID of the next process then never
     * sees its transfer complete. Start every process from a block reset,
     * as the reader leaves the bus after each READ ID. */
    fmi_reset(bus);
    if (nand_read_id(bus, 0, id)) {
        fprintf(stderr, "k48nand: FMI%d CE0: READ ID failed -- not going on blind\n", bus);
        return 0;
    }
    if (id[0] == 0x50 && id[1] == 0x50) {
        fprintf(stderr, "k48nand: FMI%d CE0 reads %02x %02x %02x %02x (\"PPN\"): not raw NAND.  Nothing but "
                "that READ ID was sent to it.\n", bus, id[0], id[1], id[2], id[3]);
        flash_ppn = 1;
        return 0;
    }
    checked |= 1u << bus;
#else
    (void)bus;
#endif
    return 1;
}

/* A bus is usable when it is clocked; IF_CTRL is kept as iBoot left it, or 0xffff
 * (the slow value openiBoot's h2fmi_init_bus starts with) when it is zero. */
static int claim(int bus)
{
    if (!gates_on(bus)) {
        fprintf(stderr, "k48nand: FMI%d clock gates off (0x%08x 0x%08x): run `k48nand init`\n", bus,
                pmgr_rd(GATE_FMI(bus)), pmgr_rd(GATE_BCH(bus)));
        return 0;
    }
    if (!lock_bus(bus))
        return 0;
    timing[bus] = RAW(bus, B_FMC, FMC_IFCTRL) & 0xfffff;
    if (!timing[bus])
        timing[bus] = 0xffff;
    return flash_is_raw(bus);
}

/* clock gate on: low nibble 0xf, then wait until the state nibble (bits 4-7)
 * follows -- openiBoot plat-a4 clock_gate_switch, Cascadia gate_set_on */
static int gate_set_on(uint32_t off)
{
    uint32_t v = pmgr_rd(off);
    pmgr_wr(off, v | 0xf);
    for (uint64_t t0 = now_us();; ) {
        v = pmgr_rd(off);
        if (!((v ^ v >> 4) & 0xf))
            break;
        if (now_us() - t0 > 100000) {
            fprintf(stderr, "k48nand: PMGR 0x%08x stuck at 0x%08x\n", PMGR_PA + off, v);
            return -1;
        }
    }
    if (trace)
        printf("    . PMGR 0x%08x       == 0x%08x\n", PMGR_PA + off, v);
    return 0;
}

/* Busy-wait: a sleep lasts at least a scheduler tick (10 ms at HZ=100 without
 * high-resolution timers), which made every page read take that long. */
static void delay_us(unsigned us)
{
#ifdef K48NAND_KERNEL
    udelay(us);
#else
    uint64_t t0 = now_us();
    while (now_us() - t0 < us)
        ;
#endif
}

/* h2fmi_reset: block reset (bit 31 of the FMI gate register, held 1 us there;
 * 5 us here; the A4's reset-capable gates include 0x27 and 0x29), FMI stop, FMC
 * on in SDR, timing. */
#define NONE            0xffffffffu
static int pipe_fmt[NBUS];      /* the read pipeline's page format is in the registers */

static void fmi_reset(int bus)
{
    uint32_t off = GATE_FMI(bus);
    pipe_fmt[bus] = 0;
    if (trace)
        printf("  block reset FMI%d\n", bus);
    pmgr_wr(off, pmgr_rd(off) | 0x80000000u);
    delay_us(5);
    pmgr_wr(off, pmgr_rd(off) & ~0x80000000u);
    wr(bus, B_FMI, FMI_CTRL, 6);
    wr(bus, B_FMC, FMC_ON, 1);
    wr(bus, B_FMC, FMC_IFCTRL, timing[bus]);
}

/* h2fmi_clear_interrupt */
static void clear_irqs(int bus)
{
    wr(bus, B_FMC, FMC_INTMASK, 0);
    wr(bus, B_FMI, FMI_INTEN, 0);
    wr(bus, B_FMC, FMC_FSTATUS, 0x31ffff);
    wr(bus, B_FMI, FMI_INTPND, 0xf);
}

static void ce_on(int bus, int ce)
{
    wr(bus, B_FMC, FMC_CECTRL, 1u << ce);
}

static void ce_off(int bus, int ce)
{
    wr(bus, B_FMC, FMC_CECTRL, rd(bus, B_FMC, FMC_CECTRL) & ~(1u << ce));
}

static void nand_cmd(int bus, uint32_t cmd)
{
    wr(bus, B_FMC, FMC_CMD, cmd);   /* allowlist in wr() */
}

/* ---- chip and board rows (openiBoot plat-a4/h2fmi.c, CONFIG_IPAD_1G) ---------- */

/* chip ID bytes as READ ID returns them; blocks per CE, pages per block, page and
 * spare bytes, +0x10 (unknown), bbt format, banks (dies) per CE */
struct chip {
    uint8_t id[4];
    uint16_t blocks, ppb, page, spare;
    uint32_t req, bbt, dies;
};
static const struct chip CHIPS[] = {
    { { 0xec, 0xd7, 0x94, 0x72 }, 0x1038, 0x80, 0x2000, 0x1b4, 0x0c, 8, 1 },
    { { 0xec, 0xde, 0xd5, 0x72 }, 0x2070, 0x80, 0x2000, 0x1b4, 0x0c, 8, 2 },
    { { 0xad, 0xd5, 0x14, 0xb6 }, 0x1000, 0x80, 0x1000, 0x080, 0x04, 3, 1 },
    { { 0xad, 0xd7, 0x94, 0x25 }, 0x2000, 0x80, 0x1000, 0x0e0, 0x0c, 3, 1 },
    { { 0x98, 0xe7, 0x94, 0x32 }, 0x1004, 0x80, 0x2000, 0x1c0, 0x10, 1, 1 },
    { { 0x98, 0xd7, 0x94, 0x32 }, 0x1034, 0x80, 0x2000, 0x178, 0x08, 1, 1 },
    { { 0x98, 0xde, 0x95, 0x32 }, 0x2068, 0x80, 0x2000, 0x178, 0x08, 1, 2 },
    { { 0x98, 0xee, 0x95, 0x32 }, 0x2008, 0x80, 0x2000, 0x1c0, 0x18, 1, 2 },
    { { 0x2c, 0x68, 0x04, 0x46 }, 0x1000, 0x100, 0x1000, 0x0e0, 0x0c, 7, 1 },
};

/* Board and timing rows, keyed as openiBoot's nand_board_id: the CE groups that
 * have chips (masks 0x3333 and 0xcccc over bit = bus * 8 + CE) and the CEs per
 * group; then the VSVFL vendor type and the 8 timing requirement bytes. */
struct board {
    uint8_t id[4], ngroups, per;
    uint32_t vendor;
    uint8_t t[8];
};
#define T_1E    { 0x1e, 0x0f, 0x0a, 0x1e, 0x0f, 0x0a, 0x19, 0x0f }
#define T_1E14  { 0x1e, 0x0f, 0x0a, 0x1e, 0x0f, 0x0a, 0x14, 0x0f }
#define T_19    { 0x19, 0x0c, 0x0a, 0x19, 0x0c, 0x0a, 0x14, 0x0f }
#define T_1919  { 0x19, 0x0c, 0x0a, 0x19, 0x0c, 0x0a, 0x14, 0x19 }
static const struct board BOARDS[] = {
    { { 0xec, 0xd7, 0x94, 0x72 }, 1, 2, 0x100014, T_1E },
    { { 0xec, 0xd7, 0x94, 0x72 }, 2, 2, 0x100014, T_1E },
    { { 0xec, 0xd7, 0x94, 0x72 }, 2, 4, 0x100014, T_1E },
    { { 0xec, 0xde, 0xd5, 0x72 }, 2, 4, 0x100014, T_1E14 },
    { { 0x2c, 0x68, 0x04, 0x46 }, 1, 4, 0x120014, T_19 },
    { { 0x2c, 0x68, 0x04, 0x46 }, 2, 4, 0x120014, T_19 },
    { { 0x2c, 0x68, 0x04, 0x46 }, 2, 2, 0x120014, T_19 },
    { { 0x98, 0xd7, 0x94, 0x32 }, 2, 2, 0x150011, T_1919 },
    { { 0x98, 0xd7, 0x94, 0x32 }, 2, 4, 0x150011, T_1919 },
    { { 0x98, 0xde, 0x95, 0x32 }, 2, 4, 0x150011, T_1919 },
    { { 0x98, 0xe7, 0x94, 0x32 }, 2, 4, 0x150011, T_1919 },
    { { 0x98, 0xe7, 0x94, 0x32 }, 2, 2, 0x150011, T_1919 },
    { { 0x98, 0xee, 0x95, 0x32 }, 2, 4, 0x150011, T_1919 },
    { { 0xad, 0xd7, 0x94, 0x25 }, 2, 2, 0x100014, T_19 },
    { { 0xad, 0xd5, 0x14, 0xb6 }, 1, 4, 0x100014, T_19 },
    { { 0xad, 0xd5, 0x14, 0xb6 }, 2, 4, 0x100014, T_19 },
};

/* ECC strength by spare bytes per 1 KB sector (h2fmi_calculate_ecc_bits) */
static const uint8_t ECC_TABLE[][2] = { { 53, 30 }, { 51, 29 }, { 44, 25 }, { 28, 16 }, { 27, 15 } };

struct geom {
    const struct chip *c;
    unsigned sectors, ecc_bits, parity, ppb2, bpd, stride;
    uint32_t cfg, datsiz, ecc_cfg;
};

static uint32_t ecc_cfg_a4(unsigned thr)
{
    return (thr & 0x1f) << 8 | 0x20000;     /* iDroid h2fmi_set_format */
}

static int geom_for(const uint8_t *id, struct geom *g)
{
    memset(g, 0, sizeof(*g));
    for (size_t i = 0; i < sizeof(CHIPS) / sizeof(CHIPS[0]); i++)
        if (!memcmp(CHIPS[i].id, id, 4))
            g->c = &CHIPS[i];
    if (!g->c)
        return -1;
    g->sectors = g->c->page >> 10;
    unsigned per = (g->c->spare - META_BYTES) / g->sectors;
    for (size_t i = 0; i < sizeof(ECC_TABLE) / sizeof(ECC_TABLE[0]) && !g->ecc_bits; i++)
        if (per >= ECC_TABLE[i][0])
            g->ecc_bits = ECC_TABLE[i][1];
    if (!g->ecc_bits)
        return -1;
    g->parity = (14 * g->ecc_bits + 7) / 8;
    for (g->ppb2 = 1; g->ppb2 < g->c->ppb; g->ppb2 <<= 1)
        ;
    g->bpd = g->c->blocks / g->c->dies;
    if (g->c->blocks & (g->c->blocks - 1))
        for (g->stride = 1; g->stride < g->bpd; g->stride <<= 1)
            ;
    else
        g->stride = g->bpd;
    g->cfg = (g->ecc_bits & 0x1f) << 3 | 5;
    g->datsiz = g->sectors | 1u << 18 | (META_BYTES & 0x3f) << 19 | (META_BYTES & 0x3f) << 25;
    g->ecc_cfg = ecc_cfg_a4(ecc_thr < 0 ? g->ecc_bits + 1 : (unsigned)ecc_thr);
    return 0;
}

/* linear block -> row address: dies are stride apart */
static uint32_t row_of(const struct geom *g, uint32_t blk, uint32_t pg)
{
    return ((blk / g->bpd) * g->stride + blk % g->bpd) * g->ppb2 + pg;
}

static int popcount32(uint32_t v)
{
    int n = 0;
    for (; v; v &= v - 1)
        n++;
    return n;
}

/* openiBoot's board ID: groups by masks 0x3333 / 0xcccc, all non-empty groups the
 * same size (else "Chip IDs not symmetric": *ngroups = -1) */
static const struct board *board_for(const uint8_t *id, uint32_t cemap, int *ngroups, int *per)
{
    static const uint32_t MASKS[] = { 0x3333, 0xcccc };
    int first = popcount32(cemap & MASKS[0]), ng = 0;
    *per = 0;
    for (size_t i = 0; i < 2; i++) {
        uint32_t bits = cemap & MASKS[i];
        if (!bits)
            continue;
        if (popcount32(bits) != first) {
            *ngroups = -1;
            return NULL;
        }
        ng++;
    }
    *ngroups = ng;
    if (!ng)
        return NULL;
    *per = popcount32(cemap) / ng;
    const struct board *bd = NULL;
    for (size_t i = 0; i < sizeof(BOARDS) / sizeof(BOARDS[0]); i++)
        if (!memcmp(BOARDS[i].id, id, 4) && BOARDS[i].ngroups == ng && BOARDS[i].per == *per)
            bd = &BOARDS[i];
    return bd;
}

static int vsvfl_banks(uint32_t vendor)
{
    switch (vendor) {
    case 0x100014: case 0x120014: case 0x140014: case 0x150011: case 0x150010:
    case 0x160010: case 0x160011: case 0x110012: case 0x130012: case 0x010012:
    case 0x100010:
        return 2;
    case 0x140013: case 0x120013: case 0x010013:
        return 4;
    case 0x010001: case 0x170015:
        return 1;
    }
    return 0;
}

/* YAFTL: the BTOC of a superblock holds one u32 LPN per user page; it takes the
 * superblock's last n pages, n the smallest with 4 * (PPSB - n) <= n * (page - 4) */
static unsigned btoc_pages(unsigned ppsb, unsigned page)
{
    unsigned n = 1;
    while (4ull * (ppsb - n) > (uint64_t)n * (page - 4))
        n++;
    return n;
}

/* ---- state: what `id` found ------------------------------------------------- */

static uint32_t cemap;
static uint8_t chip_id[8];
static struct geom G;
static int identified;          /* nand_identify() found a chip in the table */

#ifdef K48NAND_KERNEL
static int load_state(void)
{
    return identified ? 0 : -1;
}
#else
static void save_state(void)
{
    FILE *f = fopen(state_file(), "w");
    if (!f) {
        perror(state_file());
        return;
    }
    fprintf(f, "cemap 0x%04x\nid", cemap);
    for (int i = 0; i < 8; i++)
        fprintf(f, " %02x", chip_id[i]);
    fprintf(f, "\n");
    fclose(f);
}

static int load_state(void)
{
    unsigned m, b[8];
    FILE *f = fopen(state_file(), "r");
    if (!f || fscanf(f, "cemap %x id %x %x %x %x %x %x %x %x", &m, &b[0], &b[1], &b[2], &b[3],
                     &b[4], &b[5], &b[6], &b[7]) != 9) {
        if (f)
            fclose(f);
        fprintf(stderr, "k48nand: no %s: run `k48nand id` first (nothing addresses a CE outside\n"
                "the ce-bitmap it finds)\n", state_file());
        return -1;
    }
    fclose(f);
    cemap = m;
    for (int i = 0; i < 8; i++)
        chip_id[i] = b[i];
    if (getenv("K48NAND_CEMAP"))
        cemap = strtoul(getenv("K48NAND_CEMAP"), NULL, 0);
    if (geom_for(chip_id, &G)) {
        fprintf(stderr, "k48nand: chip %02x %02x %02x %02x is not in the iPad 1 table\n",
                chip_id[0], chip_id[1], chip_id[2], chip_id[3]);
        return -1;
    }
    identified = 1;
    return 0;
}
#endif

static int ce_present(int bus, int ce)
{
    if (bus < 0 || bus >= NBUS || ce < 0 || ce >= NCE_BUS || !(cemap & 1u << (bus * 8 + ce))) {
        fprintf(stderr, "k48nand: FMI%d CE%d is not in the ce-bitmap 0x%04x; refusing\n", bus, ce, cemap);
        return 0;
    }
    return 1;
}

/* ---- whitening and AES ---------------------------------------------------------- */

/* Metadata whitening: an LCG from 0x50f4546a, 763 steps per entry; the first 3
 * metadata words are XORed with T[(row + i) & 0xff]. */
static uint32_t WT[256];

static void whiten_init(void)
{
    uint32_t v = 0x50f4546a;
    for (int i = 0; i < 256; i++) {
        for (int k = 0; k < 763; k++)
            v = v * 0x19660d + 0x3c6ef35f;
        WT[i] = v;
    }
}

static void meta_unwhiten(const uint8_t *in, uint8_t *out, uint32_t row)
{
    uint8_t m[12];
    memset(m, 0xff, sizeof(m));
    memcpy(m, in, META_BYTES);
    for (int i = 0; i < 3; i++) {
        uint32_t w = (uint32_t)m[4 * i] | m[4 * i + 1] << 8 | m[4 * i + 2] << 16 | (uint32_t)m[4 * i + 3] << 24;
        w ^= WT[(row + i) & 0xff];
        for (int k = 0; k < 4; k++)
            m[4 * i + k] = w >> (8 * k);
    }
    memcpy(out, m, META_BYTES);
}

/* Data whitening: AES-128-CBC.  FTL user data: USER key, IV from the LPN; all
 * other pages: META key, IV from the row. */
static const uint8_t KEY_USER[16] = { 0xf6, 0x5d, 0xae, 0x95, 0x0e, 0x90, 0x6c, 0x42,
                                      0xb2, 0x54, 0xcc, 0x58, 0xfc, 0x78, 0xee, 0xce };
static const uint8_t KEY_META[16] = { 0x92, 0xa7, 0x42, 0xab, 0x08, 0xc9, 0x69, 0xbf,
                                      0x00, 0x6c, 0x94, 0x12, 0xd3, 0xcc, 0x79, 0xa5 };

/* IV: four LFSR steps of the seed, little-endian words.  The constant only
 * matters when one of the seed's low 4 bits is set (iv_depends). */
static void iv_for_poly(uint32_t v, uint32_t poly, uint8_t iv[16])
{
    for (int k = 0; k < 4; k++) {
        v = v & 1 ? (v >> 1) ^ poly : v >> 1;
        for (int j = 0; j < 4; j++)
            iv[4 * k + j] = v >> (8 * j);
    }
}

static int iv_depends(uint32_t seed)
{
    return (seed & 0xf) != 0;
}

static uint8_t SBOX[256], ISBOX[256];

static uint8_t xt(uint8_t a)
{
    return (uint8_t)(a << 1) ^ (a & 0x80 ? 0x1b : 0);
}

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1)
            r ^= a;
        a = xt(a);
        b >>= 1;
    }
    return r;
}

static void aes_init(void)
{
    uint8_t p = 1, q = 1;
    do {
        p = p ^ xt(p);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if (q & 0x80)
            q ^= 0x09;
        uint8_t x = q ^ (uint8_t)(q << 1 | q >> 7) ^ (uint8_t)(q << 2 | q >> 6) ^
                    (uint8_t)(q << 3 | q >> 5) ^ (uint8_t)(q << 4 | q >> 4);
        SBOX[p] = x ^ 0x63;
    } while (p != 1);
    SBOX[0] = 0x63;
    for (int i = 0; i < 256; i++)
        ISBOX[SBOX[i]] = i;
}

static void aes_expand(const uint8_t key[16], uint8_t rk[176])
{
    uint8_t rcon = 1;
    memcpy(rk, key, 16);
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if (i % 16 == 0) {
            uint8_t u = t[0];
            t[0] = SBOX[t[1]] ^ rcon;
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[u];
            rcon = xt(rcon);
        }
        for (int k = 0; k < 4; k++)
            rk[i + k] = rk[i - 16 + k] ^ t[k];
    }
}

static void aes_decrypt_block(const uint8_t rk[176], uint8_t s[16])
{
    for (int i = 0; i < 16; i++)
        s[i] ^= rk[160 + i];
    for (int r = 9; r >= 0; r--) {
        uint8_t t[16];
        for (int c = 0; c < 4; c++)
            for (int w = 0; w < 4; w++)
                t[4 * ((c + w) % 4) + w] = ISBOX[s[4 * c + w]];
        for (int i = 0; i < 16; i++)
            t[i] ^= rk[16 * r + i];
        if (r)
            for (int c = 0; c < 4; c++) {
                uint8_t *a = t + 4 * c, b0 = a[0], b1 = a[1], b2 = a[2], b3 = a[3];
                a[0] = gmul(b0, 14) ^ gmul(b1, 11) ^ gmul(b2, 13) ^ gmul(b3, 9);
                a[1] = gmul(b0, 9) ^ gmul(b1, 14) ^ gmul(b2, 11) ^ gmul(b3, 13);
                a[2] = gmul(b0, 13) ^ gmul(b1, 9) ^ gmul(b2, 14) ^ gmul(b3, 11);
                a[3] = gmul(b0, 11) ^ gmul(b1, 13) ^ gmul(b2, 9) ^ gmul(b3, 14);
            }
        memcpy(s, t, 16);
    }
}

static void aes_encrypt_block(const uint8_t rk[176], uint8_t s[16])
{
    for (int i = 0; i < 16; i++)
        s[i] ^= rk[i];
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        for (int c = 0; c < 4; c++)             /* SubBytes, ShiftRows */
            for (int w = 0; w < 4; w++)
                t[4 * c + w] = SBOX[s[4 * ((c + w) % 4) + w]];
        if (r < 10)                             /* MixColumns */
            for (int c = 0; c < 4; c++) {
                uint8_t *a = t + 4 * c, b0 = a[0], b1 = a[1], b2 = a[2], b3 = a[3];
                a[0] = gmul(b0, 2) ^ gmul(b1, 3) ^ b2 ^ b3;
                a[1] = b0 ^ gmul(b1, 2) ^ gmul(b2, 3) ^ b3;
                a[2] = b0 ^ b1 ^ gmul(b2, 2) ^ gmul(b3, 3);
                a[3] = gmul(b0, 3) ^ b1 ^ b2 ^ gmul(b3, 2);
            }
        for (int i = 0; i < 16; i++)
            s[i] = t[i] ^ rk[16 * r + i];
    }
}

/* byte-wise AES-128-CBC encryption, the inverse of aes_cbc_decrypt_p: what a
 * page writer applies to data before it is programmed */
static void aes_cbc_encrypt_p(const uint8_t key[16], uint32_t seed, uint32_t poly, const uint8_t *in,
                              uint8_t *out, size_t len)
{
    uint8_t rk[176], iv[16];
    aes_expand(key, rk);
    iv_for_poly(seed, poly, iv);
    for (size_t o = 0; o + 16 <= len; o += 16) {
        for (int i = 0; i < 16; i++)
            iv[i] ^= in[o + i];
        aes_encrypt_block(rk, iv);
        memcpy(out + o, iv, 16);
    }
}

/* metadata whitening is an XOR: the same operation both ways */
static void meta_whiten(const uint8_t *in, uint8_t *out, uint32_t row)
{
    meta_unwhiten(in, out, row);
}

/* byte-wise reference AES-128-CBC; aesf_cbc_p below is the fast one */
static void aes_cbc_decrypt_p(const uint8_t key[16], uint32_t seed, uint32_t poly, const uint8_t *in,
                              uint8_t *out, size_t len)
{
    uint8_t rk[176], iv[16];
    aes_expand(key, rk);
    iv_for_poly(seed, poly, iv);
    for (size_t o = 0; o + 16 <= len; o += 16) {
        uint8_t b[16];
        memcpy(b, in + o, 16);
        aes_decrypt_block(rk, b);
        for (int i = 0; i < 16; i++)
            b[i] ^= iv[i];
        memcpy(iv, in + o, 16);
        memcpy(out + o, b, 16);
    }
}

/* Table AES (the equivalent inverse cipher, as rijndael-alg-fst.c), from
 * k93iosnand.c: the byte-wise one costs more than the NAND read per page. */
static uint32_t Td[4][256];
static uint32_t DK_USER[44], DK_META[44];

#define GETU32(p)       ((uint32_t)(p)[0] << 24 | (uint32_t)(p)[1] << 16 | (uint32_t)(p)[2] << 8 | (p)[3])

/* The kernel's bit-sliced NEON AES (k48aes-neon.S), eight blocks at a time:
 * half the tables' time on the A4.  Its key schedule sits 16 bytes past a
 * 32-byte boundary, and it changes d8-d15, which its caller must keep. */
#ifdef K48NAND_NEON
void aesbs_convert_key(uint8_t out[], const uint32_t rk[], int rounds);
void aesbs_cbc_decrypt(uint8_t out[], const uint8_t in[], const uint8_t rk[], int rounds, int blocks,
                       uint8_t iv[]);
void aesbs_cbc_encrypt8(uint8_t out[], const uint8_t in[], const uint8_t rk[], int rounds, int blocks,
                        const uint8_t iv[128], unsigned stride);
static struct bskey {
    uint8_t pad[16], rk[16 + 9 * 128 + 16];
} __attribute__((aligned(32))) BS_USER, BS_META;

static void neon_key(const uint8_t key[16], struct bskey *k)
{
    uint64_t keep[8];
    uint32_t rk[44];
    uint8_t b[176];
    aes_expand(key, b);
    memcpy(rk, b, sizeof(rk));
    __asm__ volatile("vstmia %0, {d8-d15}" : : "r"(keep) : "memory");
    aesbs_convert_key(k->rk, rk, 10);
    __asm__ volatile("vldmia %0, {d8-d15}" : : "r"(keep) : "memory");
}

static void neon_cbc(const struct bskey *k, uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t len)
{
    uint64_t keep[8];
    __asm__ volatile("vstmia %0, {d8-d15}" : : "r"(keep) : "memory");
    aesbs_cbc_decrypt(out, in, k->rk, 10, (int)(len / 16), iv);
    __asm__ volatile("vldmia %0, {d8-d15}" : : "r"(keep) : "memory");
}
#else
#define neon_key(key, k)        ((void)0)
#endif

static void aesf_key(const uint8_t key[16], uint32_t dk[44])
{
    uint8_t rk[176];
    uint32_t ek[44];
    aes_expand(key, rk);
    for (int i = 0; i < 44; i++)
        ek[i] = GETU32(rk + 4 * i);
    for (int r = 0; r <= 10; r++)
        for (int k = 0; k < 4; k++)
            dk[4 * r + k] = ek[4 * (10 - r) + k];
    for (int i = 4; i < 40; i++) {
        uint32_t w = dk[i];
        dk[i] = Td[0][SBOX[w >> 24]] ^ Td[1][SBOX[w >> 16 & 0xff]] ^ Td[2][SBOX[w >> 8 & 0xff]] ^
                Td[3][SBOX[w & 0xff]];
    }
}

static void aesf_init(void)
{
    for (int x = 0; x < 256; x++) {
        uint8_t s = ISBOX[x];
        uint32_t w = (uint32_t)gmul(s, 14) << 24 | (uint32_t)gmul(s, 9) << 16 | (uint32_t)gmul(s, 13) << 8 |
                     gmul(s, 11);
        Td[0][x] = w;
        Td[1][x] = w >> 8 | w << 24;
        Td[2][x] = w >> 16 | w << 16;
        Td[3][x] = w >> 24 | w << 8;
    }
    aesf_key(KEY_USER, DK_USER);
    aesf_key(KEY_META, DK_META);
    neon_key(KEY_USER, &BS_USER);
    neon_key(KEY_META, &BS_META);
}

static void aesf_block(const uint32_t *rk, const uint8_t *in, uint32_t o[4])
{
    uint32_t s0 = GETU32(in) ^ rk[0], s1 = GETU32(in + 4) ^ rk[1];
    uint32_t s2 = GETU32(in + 8) ^ rk[2], s3 = GETU32(in + 12) ^ rk[3], t0, t1, t2, t3;
    for (int r = 1; r < 10; r++) {
        rk += 4;
        t0 = Td[0][s0 >> 24] ^ Td[1][s3 >> 16 & 0xff] ^ Td[2][s2 >> 8 & 0xff] ^ Td[3][s1 & 0xff] ^ rk[0];
        t1 = Td[0][s1 >> 24] ^ Td[1][s0 >> 16 & 0xff] ^ Td[2][s3 >> 8 & 0xff] ^ Td[3][s2 & 0xff] ^ rk[1];
        t2 = Td[0][s2 >> 24] ^ Td[1][s1 >> 16 & 0xff] ^ Td[2][s0 >> 8 & 0xff] ^ Td[3][s3 & 0xff] ^ rk[2];
        t3 = Td[0][s3 >> 24] ^ Td[1][s2 >> 16 & 0xff] ^ Td[2][s1 >> 8 & 0xff] ^ Td[3][s0 & 0xff] ^ rk[3];
        s0 = t0, s1 = t1, s2 = t2, s3 = t3;
    }
    rk += 4;
#define IS(x, n)        ((uint32_t)ISBOX[(x) >> (n) & 0xff] << (n))
    o[0] = (IS(s0, 24) | IS(s3, 16) | IS(s2, 8) | IS(s1, 0)) ^ rk[0];
    o[1] = (IS(s1, 24) | IS(s0, 16) | IS(s3, 8) | IS(s2, 0)) ^ rk[1];
    o[2] = (IS(s2, 24) | IS(s1, 16) | IS(s0, 8) | IS(s3, 0)) ^ rk[2];
    o[3] = (IS(s3, 24) | IS(s2, 16) | IS(s1, 8) | IS(s0, 0)) ^ rk[3];
#undef IS
}

/* in == out is fine */
static void aesf_cbc_p(const uint32_t *dk, uint32_t seed, uint32_t poly, const uint8_t *in, uint8_t *out,
                       size_t len)
{
    uint8_t iv[16], c[16];
    uint32_t o[4];
    iv_for_poly(seed, poly, iv);
    for (size_t p = 0; p + 16 <= len; p += 16) {
        memcpy(c, in + p, 16);
        aesf_block(dk, c, o);
        for (int i = 0; i < 16; i++)
            out[p + i] = (uint8_t)(o[i / 4] >> (24 - 8 * (i % 4))) ^ iv[i];
        memcpy(iv, c, 16);
    }
}

static void aesf_cbc(const uint32_t *dk, uint32_t seed, const uint8_t *in, uint8_t *out, size_t len)
{
#ifdef K48NAND_NEON
    if (len >= 16 && (dk == DK_USER || dk == DK_META)) {
        uint8_t iv[16];
        iv_for_poly(seed, iv_poly, iv);
        neon_cbc(dk == DK_USER ? &BS_USER : &BS_META, iv, in, out, len);
        return;
    }
#endif
    aesf_cbc_p(dk, seed, iv_poly, in, out, len);
}

static int aesf_check(void)
{
    uint8_t in[256], a[256], b[256];
    uint32_t x = 0x93939393u;
    for (int i = 0; i < 256; i++) {
        x = x * 1103515245u + 12345u;
        in[i] = x >> 16;
    }
    for (int k = 0; k < 4; k++) {
        uint32_t poly = k & 2 ? POLY_B : POLY_A;
        aes_cbc_decrypt_p(k & 1 ? KEY_META : KEY_USER, 0x1234567u + k, poly, in, a, sizeof(in));
        aesf_cbc_p(k & 1 ? DK_META : DK_USER, 0x1234567u + k, poly, in, b, sizeof(in));
        if (memcmp(a, b, sizeof(a))) {
            fprintf(stderr, "k48nand: table AES disagrees with the byte-wise one (case %d)\n", k);
            return -1;
        }
    }
#ifdef K48NAND_NEON
    for (int k = 0; k < 2; k++) {
        aes_cbc_decrypt_p(k ? KEY_META : KEY_USER, 0x7654321u + k, iv_poly, in, a, sizeof(in));
        aesf_cbc(k ? DK_META : DK_USER, 0x7654321u + k, in, b, sizeof(in));
        if (memcmp(a, b, sizeof(a))) {
            fprintf(stderr, "k48nand: NEON AES disagrees with the byte-wise one (case %d)\n", k);
            return -1;
        }
    }
#endif
    return 0;
}

/* ---- DMA: the CDMA engine takes the page and decrypts it ------------------------ */

#include "k48dma.c"

/* ---- ECC results ------------------------------------------------------------------ */

struct eccres {
    uint32_t pnd, sec[16];
    int n, empty, failed, uecc, maxfix, flag, status;   /* status: 1 ok, 2 erased, <0 error */
};

/* iDroid h2fmi_check_ecc: per sector bit 1 empty, bit 2 failed, bit 0
 * uncorrectable, else bits 16-20 corrected; page erased when every sector is
 * empty, 0x80000025 when every sector failed.  PND bit 3 is the page flag
 * (iDroid: -EUCLEAN, openiBoot: UECC; set against the ECC_CFG threshold). */
static void ecc_collect(int bus, int nsec, struct eccres *e)
{
    memset(e, 0, sizeof(*e));
    e->n = nsec;
    e->pnd = rd(bus, B_ECC, ECC_PND);
    wr(bus, B_ECC, ECC_PND, e->pnd);
    e->maxfix = e->pnd >> 16 & 0x1f;
    e->flag = !!(e->pnd & 8);
    for (int s = 0; s < nsec; s++) {
        uint32_t v = e->sec[s] = ecc_result(bus);
        if (v & 2)
            e->empty++;
        else if (v & 4)
            e->failed++;
        else if (v & 1)
            e->uecc++;
    }
    if (e->empty == nsec)
        e->status = 2;
    else if (e->failed == nsec)
        e->status = -0x25;
    else if (e->uecc || e->failed)
        e->status = -0x24;
    else
        e->status = 1;
}

static void ecc_print(const struct eccres *e)
{
    printf("ECC: PND 0x%08x (max corrected %d%s), page %s\n", e->pnd, e->maxfix,
           e->flag ? ", bit 3 FLAG: over the threshold or uncorrectable" : "",
           e->status == 2 ? "erased" : e->status == 1 ? "ok" :
           e->status == -0x25 ? "all sectors failed (0x80000025)" : "UNCORRECTABLE");
    for (int s = 0; s < e->n; s++) {
        uint32_t v = e->sec[s];
        printf("  sector %d: 0x%08x  ", s, v);
        if (v & 2)
            printf("empty (bits 8-13: %u)\n", v >> 8 & 0x3f);
        else if (v & 4)
            printf("failed (bit 2)\n");
        else if (v & 1)
            printf("UNCORRECTABLE\n");
        else
            printf("ok, %u bits corrected\n", v >> 16 & 0x1f);
    }
}

static const char *ecc_short(const struct eccres *e, char *buf)
{
    if (e->status == 2)
        return "erased";
    if (e->status == 1) {
        if (e->maxfix)
            snprintf(buf, 16, "ok:%d%s", e->maxfix, e->flag ? "!" : "");
        else
            snprintf(buf, 16, "ok%s", e->flag ? "!" : "");
        return buf;
    }
    return e->status == -0x25 ? "failed" : "UECC";
}

/* ---- the NAND command sequences ------------------------------------------------- */

static void dump_regs(int bus)
{
    printf("  FMI%d: CFG 0x%08x CTRL 0x%08x STAT 0x%08x INTPND 0x%08x INT_EN 0x%08x DBG0 0x%08x DATSIZ 0x%08x\n",
           bus, RAW(bus, B_FMI, 0x00), RAW(bus, B_FMI, 0x04), RAW(bus, B_FMI, 0x08), RAW(bus, B_FMI, 0x0c),
           RAW(bus, B_FMI, 0x10), RAW(bus, B_FMI, 0x1c), RAW(bus, B_FMI, 0x34));
    printf("  FMC%d: ON 0x%08x IFCTRL 0x%08x CECTRL 0x%08x RWCTRL 0x%08x CMD 0x%08x ADDR0 0x%08x "
           "ADDR1 0x%08x ANUM 0x%08x DNUM 0x%08x INTMASK 0x%08x FSTATUS 0x%08x NSTATUS 0x%08x RBB_CFG 0x%08x\n",
           bus, RAW(bus, B_FMC, 0x00), RAW(bus, B_FMC, 0x08), RAW(bus, B_FMC, 0x0c), RAW(bus, B_FMC, 0x10),
           RAW(bus, B_FMC, 0x14), RAW(bus, B_FMC, 0x18), RAW(bus, B_FMC, 0x1c), RAW(bus, B_FMC, 0x20),
           RAW(bus, B_FMC, 0x24), RAW(bus, B_FMC, 0x40), RAW(bus, B_FMC, 0x44), RAW(bus, B_FMC, 0x48),
           RAW(bus, B_FMC, 0x4c));
    printf("  ECC%d: CFG 0x%08x PND 0x%08x MASK 0x%08x\n", bus, RAW(bus, B_ECC, 0x08), RAW(bus, B_ECC, 0x10),
           RAW(bus, B_ECC, 0x14));
}

/* after a failure: registers, CE off, interrupts cleared, block reset */
static void recover(int bus, int ce)
{
    fprintf(stderr, "k48nand: FMI%d CE%d failed; registers, then a block reset:\n", bus, ce);
    dump_regs(bus);
    k48dma_cancel(bus);
    ce_off(bus, ce);
    clear_irqs(bus);
    fmi_reset(bus);
}

static int nand_reset(int bus, int ce)
{
    settle(bus);
    op_boundary();
    if (k48_dead)
        return -1;
    if (trace)
        printf("  RESET FMI%d CE%d\n", bus, ce);
    ce_on(bus, ce);
    nand_cmd(bus, 0xff);
    wr(bus, B_FMC, FMC_RWCTRL, 1);
    int r = wait_bits(bus, B_FMC, FMC_FSTATUS, 1, 1, 100000);
    ce_off(bus, ce);
    return r;
}

/* 90 00, 8 bytes by PIO, then a block reset (h2fmi_read_chipid re-inits the bus) */
static int nand_read_id(int bus, int ce, uint8_t id[8])
{
    uint32_t w[2] = { 0, 0 };
    int r = -1;
    settle(bus);
    op_boundary();
    if (k48_dead)
        return -1;
    if (trace)
        printf("  READ ID FMI%d CE%d\n", bus, ce);
    ce_on(bus, ce);
    nand_cmd(bus, 0x90);
    wr(bus, B_FMC, FMC_ADDR0, 0);
    wr(bus, B_FMC, FMC_ANUM, 0);
    wr(bus, B_FMC, FMC_RWCTRL, 9);
    if (wait_bits(bus, B_FMC, FMC_FSTATUS, 9, 9, 100000) == 0) {
        wr(bus, B_FMI, FMI_CFG, 0);
        wr(bus, B_FMI, FMI_DATSIZ, 0x801);
        wr(bus, B_FMI, FMI_CTRL, 3);
        if (wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000) == 0 && wait_fifo(bus) == 0) {
            w[0] = fifo_word(bus);
            w[1] = fifo_word(bus);
            r = 0;
        }
    }
    fmi_reset(bus);
    ce_off(bus, ce);
    memcpy(id, w, 8);
    return r;
}

/* column 0, 3 row bytes (h2fmi_set_address) */
static void set_row(int bus, uint32_t row)
{
    wr(bus, B_FMC, FMC_ADDR1, row >> 16 & 0xff);
    wr(bus, B_FMC, FMC_ADDR0, (row & 0xffff) << 16);
    wr(bus, B_FMC, FMC_ANUM, 4);
}

/* 00 ADDR 30; 70 with the FMC polling the status byte for bit 6 (ready); the
 * bare 00 back to data output; transfer-done interrupt enabled as iDroid's
 * h2fmi_read_state_2 does.  The FMC event (INTPND bit 8) is polled, or the FMC's
 * own status-match bit (FSTATUS bit 5).  In two halves: once armed, the chip
 * fetches the page and the FMC polls it with no help from the CPU. */
static int arm_page_read(int bus, int ce, uint32_t row)
{
    ce_on(bus, ce);
    set_row(bus, row);
    nand_cmd(bus, 0x3000);
    wr(bus, B_FMC, FMC_RWCTRL, 0xb);
    if (wait_bits(bus, B_FMC, FMC_FSTATUS, 0xb, 0xb, 100000))
        return -1;
    wr(bus, B_FMC, FMC_IFCTRL, rd(bus, B_FMC, FMC_IFCTRL) & ~0x100000u);
    wr(bus, B_FMC, FMC_RBBCFG, 0x40 | 0x40 << 8);
    nand_cmd(bus, 0x70);
    wr(bus, B_FMC, FMC_RWCTRL, 1);
    if (wait_bits(bus, B_FMC, FMC_FSTATUS, 1, 1, 100000))
        return -1;
    clear_irqs(bus);
    wr(bus, B_FMC, FMC_DNUM, 0);
    wr(bus, B_FMC, FMC_RWCTRL, 0x50);
    wr(bus, B_FMC, FMC_INTMASK, 0x20);
    wr(bus, B_FMI, FMI_INTEN, 0x100);
    return 0;
}

static int page_ready(int bus, uint8_t *nstatus)
{
    int r;
    uint64_t t0 = now_us();
    uint32_t p, f;
    while (!((p = RAW(bus, B_FMI, FMI_INTPND)) & 0x100) && !((f = RAW(bus, B_FMC, FMC_FSTATUS)) & 0x20))
        if (now_us() - t0 > 2000000)
            break;
    f = RAW(bus, B_FMC, FMC_FSTATUS);
    *nstatus = RAW(bus, B_FMC, FMC_NSTATUS);
    r = (p & 0x100) || (f & 0x20) ? 0 : -1;
    if (trace || r)
        printf("    . FMI%d+0x0c INTPND  == 0x%08x, FMC FSTATUS 0x%08x (wanted bit 8 / bit 5)%s, NAND status 0x%02x\n",
               bus, p, f, r ? " TIMEOUT" : "", *nstatus);
    clear_irqs(bus);
    wr(bus, B_FMC, FMC_RWCTRL, 0);
    if (r)
        return -1;
    nand_cmd(bus, 0x0000);
    wr(bus, B_FMC, FMC_RWCTRL, 0);
    wr(bus, B_FMC, FMC_RWCTRL, 1);
    if (wait_bits(bus, B_FMC, FMC_FSTATUS, 1, 1, 100000))
        return -1;
    wr(bus, B_FMI, FMI_INTEN, 2);
    return 0;
}

static int start_page_read(int bus, int ce, uint32_t row, uint8_t *nstatus)
{
    return arm_page_read(bus, ce, row) || page_ready(bus, nstatus) ? -1 : 0;
}

/* block reset, ECC results and status cleared (h2fmi_clear_ecc_buf: RESULT 1,
 * PND 0x1a8), then the page format (h2fmi_set_format: FMI_CFG, DATSIZ, ECC_CFG) */
static void page_format(int bus, uint32_t datsiz)
{
    fmi_reset(bus);
    wr(bus, B_ECC, ECC_RESULT, 1);
    wr(bus, B_ECC, ECC_PND, 0x1a8);
    wr(bus, B_FMI, FMI_CFG, G.cfg);
    wr(bus, B_FMI, FMI_DATSIZ, datsiz);
    wr(bus, B_ECC, ECC_CFG, G.ecc_cfg);
    wr(bus, B_FMI, FMI_INTPND, 0xffffffff);
    wr(bus, B_FMC, FMC_RWCTRL, 0);
}

/* A page read armed ahead of its read_page, one per bus: while the CPU takes a
 * page from one bus, the chip on the other fetches the next.  read_page
 * finishes the one it is asked for and drops any other; read_part, the only
 * one to arm, leaves none behind. */
static struct {
    int on, ce;                 /* on: 1 armed, 2 its transfer to the FIFO started too */
    uint32_t row;
} ahead[NBUS];

static void pipe_flush(int bus);

static void read_ahead(int bus, int ce, uint32_t row)
{
    if (trace || k48_dead || ahead[bus].on)
        return;
    settle(bus);
    pipe_flush(bus);
    page_format(bus, G.datsiz);
    if (arm_page_read(bus, ce, row)) {
        recover(bus, ce);
        return;                 /* read_page starts over and reports */
    }
    ahead[bus].on = 1;
    ahead[bus].ce = ce;
    ahead[bus].row = row;
}

/* the armed page's transfer started: the FIFO holds the first of it and the
 * controller stops there until the CPU takes it */
static void advance_ahead(int bus)
{
    uint8_t st;
    if (ahead[bus].on != 1 || k48_dead)
        return;
    if (page_ready(bus, &st)) {
        ahead[bus].on = 0;
        recover(bus, ahead[bus].ce);
        return;
    }
    wr(bus, B_FMI, FMI_CTRL, 3);
    ahead[bus].on = 2;
    k48dma_begin(bus, ahead[bus].ce, ahead[bus].row, 1);        /* else the FIFO waits for the CPU */
}

/* the chip has fetched the page: nobody takes it */
static void drop_ahead(int bus)
{
    uint8_t st;
    int on = ahead[bus].on;
    if (!on)
        return;
    ahead[bus].on = 0;
    if (k48_dead)
        return;
    k48dma_cancel(bus);
    if (on == 2)
        fmi_reset(bus);         /* ends the transfer, empties the FIFO */
    else if (page_ready(bus, &st)) {
        recover(bus, ahead[bus].ce);
        return;
    }
    ce_off(bus, ahead[bus].ce);
    clear_irqs(bus);
}

/* ---- the read pipeline: the order of iOS's h2fmi_read_multi ------------------------
 * (the IOP firmware's read state machine at 0x5030-0x5468)
 *
 * Each bus has a queue of the pages about to be read, in their order.  The
 * first two may be armed (00 ADDR 30 sent), on different CEs; the head's
 * transfer may be running.  A run starts with one block reset and one page
 * format per bus; between its pages nothing is reset and no CE is deselected.
 * When a page has been taken the bus goes on by itself, as iOS's interrupt
 * handler does: the page after the next is armed, then the next page's
 * transfer starts, so that tR runs under a transfer and a transfer under
 * whatever the CPU does with the page before.
 *
 *   pipe_add      a page joins its bus's queue
 *   pipe_advance  00 ADDR 30 for queued pages, as far as the rules allow
 *   pipe_start    CE on, 70 polled by the FMC for bit 6, 00, FMI_CTRL 3,
 *                 then the transfer engine's start
 *   pipe_take     the engine's poll and finish: the page in the caller's
 *                 buffers; transfer done, ECC results; pipe_advance, pipe_start
 *
 * A CE with a page armed gets nothing but 70 and 00 until its page is taken or
 * the driver has seen it ready; a bus gets no command while a transfer runs on
 * it.  Any failure ends the run with a block reset and the page is read again
 * by the single-page path; after SEQ_MAX_FAILS of them the pipeline stays off.
 *
 * K48NAND_SEQ=0 in the environment keeps the single-page path with one page
 * armed per bus (read_ahead) and a block reset per page. */
#define SEQ_MAX_FAILS   3
#define SEQ_PROVE       256     /* pages checked against the single-page path */
#define SEQ_RECS        64
#define PIPE_Q          4

/* How a started page transfer reaches memory.  PIO below; a DMA engine sets
 * pipe_xfer to its own three:
 *   start   FMI_CTRL 3 has just been written for the bus's next page;
 *   poll    1 when finish will not wait, 0 while the page is on its way, -1
 *           failed; never blocks;
 *   finish  the page's data and its META_BYTES of metadata into the caller's
 *           buffers, 0 or -1; after it the FIFOs are empty and FMI_INTPND bit 1
 *           (transfer done) is set or about to be.
 * At most one page per bus is between start and finish. */
struct pipe_xfer {
    int (*start)(int bus);
    int (*poll)(int bus);
    int (*finish)(int bus, uint32_t *d32, uint8_t *meta);
};

static int seq_mode = -1;       /* -1 not decided, 0 off, 1 on */
static int seq_hold;            /* the pipeline takes no page: seq_verify is reading */
static unsigned seq_fails, seq_proved, seq_nrec, seq_pages;

static struct rpipe {
    int n;                      /* pages queued, p[0] the head */
    int armed;                  /* of them, 00 ADDR 30 sent: 0 to 2 */
    int fresh;                  /* of those, sent since pipe_ripe: counted from the last */
    int xfer;                   /* the head's transfer has started */
    int took_dma;               /* the page last taken came by DMA */
    struct {
        int ce;
        uint32_t row, lpn;      /* lpn: the page's IV, or NONE */
    } p[PIPE_Q];
    const struct pipe_xfer *x;  /* what makes the head's transfer */
} rpipe[NBUS];

/* what the pipeline read, until seq_verify has read it again */
static struct seqrec {
    uint8_t bus, ce;
    int8_t status, dma;         /* dma: the engine brought it; decrypted when plain */
    uint8_t plain;
    uint32_t row, lpn;
    uint64_t hash;
} seqrec[SEQ_RECS];

static int seq_on(void)
{
    if (seq_mode < 0) {
        seq_mode = 1;
#ifndef K48NAND_KERNEL
        const char *s = getenv("K48NAND_SEQ");
        if (s && *s == '0')
            seq_mode = 0;
#endif
    }
    return seq_mode && !seq_hold && !trace && !k48_dead;
}

static void seq_off(const char *why)
{
    if (seq_mode)
        fprintf(stderr, "k48nand: read pipeline off: %s\n", why);
    seq_mode = 0;
}

/* 70, the FMC polling the status byte for bit 6; then the bare 00 back to data
 * output (IOP 0x44c0, 0x45f0, 0x5200-0x5258) */
static int pipe_ready(int bus, int ce)
{
    uint32_t p;
    uint64_t t0 = 0;
    ce_on(bus, ce);
    wr(bus, B_FMC, FMC_IFCTRL, rd(bus, B_FMC, FMC_IFCTRL) & ~0x100000u);
    wr(bus, B_FMC, FMC_RBBCFG, 0x40 | 0x40 << 8);
    nand_cmd(bus, 0x70);
    wr(bus, B_FMC, FMC_RWCTRL, 1);
    if (wait_bits(bus, B_FMC, FMC_FSTATUS, 1, 1, 100000))
        return -1;
    clear_irqs(bus);
    wr(bus, B_FMI, FMI_INTPND, 0x100);  /* no FMC event left from the page before */
    wr(bus, B_FMC, FMC_DNUM, 0);
    wr(bus, B_FMC, FMC_RWCTRL, 0x50);
    wr(bus, B_FMC, FMC_INTMASK, 0x20);
    wr(bus, B_FMI, FMI_INTEN, 0x100);
    while (!((p = RAW(bus, B_FMI, FMI_INTPND)) & 0x100) && !(RAW(bus, B_FMC, FMC_FSTATUS) & 0x20))
        if (!t0)
            t0 = now_us();
        else if (now_us() - t0 > 2000000) {
            fprintf(stderr, "k48nand: FMI%d CE%d: no ready status: INTPND 0x%08x FSTATUS 0x%08x\n", bus, ce, p,
                    RAW(bus, B_FMC, FMC_FSTATUS));
            return -1;
        }
    clear_irqs(bus);
    nand_cmd(bus, 0x0000);
    wr(bus, B_FMC, FMC_RWCTRL, 0);
    wr(bus, B_FMC, FMC_RWCTRL, 1);
    return wait_bits(bus, B_FMC, FMC_FSTATUS, 1, 1, 100000);
}

/* A run failed: registers and a block reset; then every chip that had a page
 * armed is waited for, so that the next 00 ADDR 30 finds it ready. */
static void pipe_fail(int bus, int ce)
{
    struct rpipe old = rpipe[bus];
    memset(&rpipe[bus], 0, sizeof(rpipe[bus]));
    if (old.xfer && !k48_dead) {
        dump_regs(bus);
        k48dma_cancel(bus);
        fmi_reset(bus);         /* the transfer ends before its CE goes off */
    }
    recover(bus, ce);
    for (int i = 0; i < old.armed && !k48_dead; i++)
        if (pipe_ready(bus, old.p[i].ce)) {
            recover(bus, old.p[i].ce);
            break;
        }
    if (!k48_dead) {
        wr(bus, B_FMC, FMC_CECTRL, 0);
        clear_irqs(bus);
    }
    if (++seq_fails >= SEQ_MAX_FAILS)
        seq_off("it failed too often");
}

/* Ends the bus's run: a started transfer is stopped by a block reset, every
 * armed page is waited for and left in its chip, no CE stays on. */
static void pipe_flush(int bus)
{
    struct rpipe old = rpipe[bus];
    memset(&rpipe[bus], 0, sizeof(rpipe[bus]));
    if (k48_dead || !(old.n || pipe_fmt[bus]))
        return;
    if (old.xfer)
        k48dma_cancel(bus);
    if (old.xfer)
        fmi_reset(bus);         /* ends the transfer, empties the FIFO */
    for (int i = old.xfer ? 1 : 0; i < old.armed; i++)
        if (pipe_ready(bus, old.p[i].ce)) {
            recover(bus, old.p[i].ce);
            return;
        }
    wr(bus, B_FMC, FMC_CECTRL, 0);
    clear_irqs(bus);
    pipe_fmt[bus] = 0;
}

/* 00 ADDR 30 (IOP 0x5490) for the queued pages that may have it now: none
 * while a transfer runs, two armed at most, the second on another CE than the
 * head's.  -1 when the bus failed. */
static int pipe_advance(int bus)
{
    struct rpipe *P = &rpipe[bus];
    while (!P->xfer && P->armed < P->n && P->armed < 2 && (!P->armed || P->p[1].ce != P->p[0].ce)) {
        int ce = P->p[P->armed].ce;
        if (!P->armed && !pipe_fmt[bus]) {
            page_format(bus, G.datsiz);
            pipe_fmt[bus] = 1;
        }
        ce_on(bus, ce);
        set_row(bus, P->p[P->armed].row);
        nand_cmd(bus, 0x3000);
        wr(bus, B_FMC, FMC_RWCTRL, 0xb);
        if (wait_bits(bus, B_FMC, FMC_FSTATUS, 0xb, 0xb, 100000)) {
            pipe_fail(bus, ce);
            return -1;
        }
        P->armed++;
        P->fresh++;
    }
    return 0;
}

/* Every armed page has had other work done since its 00 ADDR 30: waiting for
 * it now costs little. */
static void pipe_ripe(int bus)
{
    rpipe[bus].fresh = 0;
}

/* A page that read_page will ask for joins its bus's queue; 1 when it is in
 * it.  0 when the queue is full: the caller adds nothing more to this bus
 * until that page is in, so that pages leave the queue in the order they are
 * read. */
static int pipe_add(int bus, int ce, uint32_t row, uint32_t lpn)
{
    struct rpipe *P = &rpipe[bus];
    settle(bus);
    for (int i = 0; i < P->n; i++)
        if (P->p[i].ce == ce && P->p[i].row == row)
            return 1;
    if (!seq_on() || P->n == PIPE_Q)
        return 0;
    P->p[P->n].ce = ce;
    P->p[P->n].row = row;
    P->p[P->n].lpn = lpn;
    P->n++;
    return !pipe_advance(bus) && P->n;
}

/* PIO: the CPU empties the FIFOs in finish */
static int pio_start(int bus)
{
    return 0;
}

static int pio_poll(int bus)
{
    return 1;
}

static int pio_finish(int bus, uint32_t *d32, uint8_t *meta)
{
    for (unsigned i = 0; i < G.sectors * SECTOR / 4; i += 8) {
        if (wait_fifo(bus))
            return -1;
        for (int k = 0; k < 8; k++)
            d32[i + k] = fifo_word(bus);
    }
    for (int k = 0; k < META_BYTES; k++)
        meta[k] = meta_byte(bus);
    return 0;
}

static const struct pipe_xfer pipe_pio = { pio_start, pio_poll, pio_finish };
static const struct pipe_xfer *pipe_xfer = &pipe_pio;

/* The CDMA: the page is decrypted on its way when its LPN is known. */
static int cdma_start(int bus)
{
    struct dma_key k = { rpipe[bus].p[0].lpn == NONE ? NULL : DK_USER, rpipe[bus].p[0].lpn };
    return k48dma_start(bus, &k);
}

static int cdma_finish(int bus, uint32_t *d32, uint8_t *meta)
{
    return k48dma_end(bus, (uint8_t *)d32, meta);
}

static const struct pipe_xfer pipe_cdma = { cdma_start, k48dma_poll, cdma_finish };

/* The head's transfer started (IOP 0x5258-0x5288): by PIO the FIFO holds the
 * first of it and the controller stops there until the CPU takes it; a DMA
 * channel takes all of it.  Without now, a head armed since pipe_ripe is left
 * to its tR: the wait for it would keep the CPU from the other bus. */
static int pipe_start(int bus, int now)
{
    struct rpipe *P = &rpipe[bus];
    if (!P->armed || P->xfer || k48_dead || (!now && P->fresh == P->armed))
        return 0;
    if (pipe_ready(bus, P->p[0].ce)) {
        pipe_fail(bus, P->p[0].ce);
        return -1;
    }
    wr(bus, B_FMI, FMI_INTEN, 2);
    wr(bus, B_FMI, FMI_CTRL, 3);
    P->xfer = 1;
    P->x = &pipe_cdma;          /* when it does not start, the FIFO is untouched */
    if (P->x->start(bus) && (P->x = pipe_xfer)->start(bus)) {
        pipe_fail(bus, P->p[0].ce);
        return -1;
    }
    return 0;
}

/* The head page into the caller's buffers and its ECC verdict; then the bus
 * goes on with the pages behind it.  -1 when the bus failed (block reset done,
 * queue empty). */
static int pipe_take(int bus, uint32_t *d32, uint8_t *meta, struct eccres *e)
{
    struct rpipe *P = &rpipe[bus];
    int ce = P->p[0].ce, r;
    uint64_t t0 = 0;
    if (pipe_start(bus, 1))
        return -1;
    pipe_ripe(bus);
    while (!(r = P->x->poll(bus)))
        if (!t0)
            t0 = now_us();
        else if (now_us() - t0 > 100000)
            r = -1;
    if (r < 0 || P->x->finish(bus, d32, meta) ||
        (P->x != &pipe_cdma && wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000))) { /* k48dma_end has waited */
        k48dma_untag();
        pipe_fail(bus, ce);
        return -1;
    }
    ecc_collect(bus, G.sectors, e);
    P->n--;
    P->armed--;
    P->xfer = 0;
    P->took_dma = P->x == &pipe_cdma;
    memmove(&P->p[0], &P->p[1], P->n * sizeof(P->p[0]));
    if (!pipe_advance(bus) && seq_on())
        pipe_start(bus, 0);     /* a failure here: this page is good, the next is read alone */
    return 0;
}

/* FNV-1a over the page and its metadata as the controller gave them */
static uint64_t seq_hash(const uint8_t *data, const uint8_t *meta)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (unsigned i = 0; i < G.sectors * SECTOR; i++)
        h = (h ^ data[i]) * 0x100000001b3ull;
    for (unsigned i = 0; i < META_BYTES; i++)
        h = (h ^ meta[i]) * 0x100000001b3ull;
    return h;
}

/* a page the pipeline read, for seq_verify; when the table is full the
 * pipeline takes no more pages until seq_verify has emptied it */
static void seq_record(int bus, int ce, uint32_t row, const uint8_t *data, const uint8_t *meta, int status, int dma)
{
    struct seqrec *r = &seqrec[seq_nrec++];
    r->bus = bus;
    r->ce = ce;
    r->row = row;
    r->status = status;
    r->dma = dma;
    r->plain = dma_tag_ptr() == data;
    r->lpn = dma_cur.seed;
    r->hash = seq_hash(data, meta);
    if (seq_nrec == SEQ_RECS)
        seq_hold = 1;
}

static int read_page(int bus, int ce, uint32_t row, uint8_t *data, uint8_t *meta, int sector_mode,
                     unsigned nsec, struct eccres *e, uint8_t *nstatus);

/* The page the DMA engine has just delivered, read again by PIO and compared
 * (k48dma_verify): the caller gets the PIO read's ECC results, and its page if
 * the two differ. */
static int verify_page(int bus, int ce, uint32_t row, uint8_t *data, uint8_t *meta, struct eccres *e,
                       uint8_t *nstatus)
{
    static uint8_t vdata[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t vmeta[META_BYTES];
    struct eccres de;
    struct dma_key want = dma_cur;
    void *tag = (void *)dma_tag_ptr();
    int mode = dma_mode, r;
    ecc_collect(bus, G.sectors, &de);
    ce_off(bus, ce);
    clear_irqs(bus);
    dma_mode = 0;
    k48dma_want(NULL, 0);
    r = read_page(bus, ce, row, vdata, vmeta, 0, G.sectors, e, nstatus);
    k48dma_want(want.dk, want.seed);
    dma_mode = mode;
    dma_tag_set(tag);
    if (r)
        return -1;
    k48dma_verify(bus, data, meta, vdata, vmeta,
                  de.status == e->status);      /* the corrected bits vary from read to read */
    return 0;
}

/* One page through the ECC engine, by PIO.
 *   sector_mode 0: the page format of both A4 drivers (all sectors + 10 metadata
 *     bytes in one transfer); the CPU takes the data FIFO 8 words at a time
 *     whenever DBG0 says data is waiting -- what the CDMA data channel does with
 *     its 8-word bursts -- then the metadata bytes, then waits for transfer done.
 *   sector_mode 1: one 1 KB sector per transfer, sector 0 with the metadata
 *     (Cascadia's fallback; unproven on the A4).
 *     With DMA on (k48dma.c) the engine takes both FIFOs instead, and the page
 *     comes back decrypted when the caller asked for that with k48dma_want;
 *     an engine failure switches it off and the page is read again by PIO.
 *   nsec < sectors (sector mode only): stop after nsec sectors.
 * Returns -1 when the bus failed (registers dumped, block reset done), else 0 and
 * the ECC verdict in *e. */
static int read_page(int bus, int ce, uint32_t row, uint8_t *data, uint8_t *meta, int sector_mode,
                     unsigned nsec, struct eccres *e, uint8_t *nstatus)
{
    uint32_t *d32 = (uint32_t *)data;
    uint32_t first = (G.datsiz & ~0xffu) | 1;
    uint32_t rest = (G.datsiz & 0x7ff00u) | 1;
    int started = 0;
    settle(bus);
    op_boundary();
    if (k48_dead)
        return -1;
    if (trace)
        printf("  READ FMI%d CE%d row 0x%06x (%s)\n", bus, ce, row, sector_mode ? "sector mode" : "page mode");
    memset(meta, 0, META_BYTES);
    k48dma_untag();
    if (rpipe[bus].n || pipe_fmt[bus]) {
        struct rpipe *P = &rpipe[bus];
        if (!sector_mode && P->armed && P->p[0].ce == ce && P->p[0].row == row && seq_on()) {
            if (!pipe_take(bus, d32, meta, e)) {
                *nstatus = 0x40;
                seq_pages++;
                if (e->status == 1 || e->status == 2) {
                    if (seq_proved < SEQ_PROVE)
                        seq_record(bus, ce, row, data, meta, e->status, rpipe[bus].took_dma);
                    return 0;
                }
                /* uncorrectable: the single-page path has the last word */
                pipe_flush(bus);
                int bad = e->status;
                if (read_page(bus, ce, row, data, meta, 0, nsec, e, nstatus))
                    return -1;
                if (e->status != bad && ++seq_fails >= SEQ_MAX_FAILS)
                    seq_off("its pages read worse than single pages");
                return 0;
            }
            /* the run failed and the bus was reset: the single-page path */
            if (k48_dead)
                return -1;
            memset(meta, 0, META_BYTES);
        } else
            pipe_flush(bus);
    }
    if (ahead[bus].on && !sector_mode && ahead[bus].ce == ce && ahead[bus].row == row) {
        started = ahead[bus].on == 2;
        ahead[bus].on = 0;
        *nstatus = 0x40;
        if (!started && page_ready(bus, nstatus))
            goto fail;
    } else {
        drop_ahead(bus);
        page_format(bus, sector_mode ? first : G.datsiz);
        if (start_page_read(bus, ce, row, nstatus))
            goto fail;
    }
    if (!sector_mode) {
        if (!started)
            wr(bus, B_FMI, FMI_CTRL, 3);
        if (k48dma_begin(bus, ce, row, 0) == 0) {
            advance_ahead(bus ^ 1);
            if (k48dma_end(bus, data, meta) == 0) {
                if (!k48dma_verify_due(bus))
                    goto collect;
                return verify_page(bus, ce, row, data, meta, e, nstatus);
            }
            /* the engine is stopped and off: this page again, by PIO */
            drop_ahead(bus ^ 1);
            page_format(bus, G.datsiz);
            if (start_page_read(bus, ce, row, nstatus))
                goto fail;
            wr(bus, B_FMI, FMI_CTRL, 3);
        }
        for (unsigned i = 0; i < G.sectors * SECTOR / 4; i += 8) {
            if (i == G.sectors * SECTOR / 8)
                advance_ahead(bus ^ 1);
            if (wait_fifo(bus))
                goto fail;
            for (int k = 0; k < 8; k++)
                d32[i + k] = fifo_word(bus);
        }
        for (int k = 0; k < META_BYTES; k++)
            meta[k] = meta_byte(bus);
        if (wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000))
            goto fail;
collect:
        nsec = G.sectors;
    } else {
        for (unsigned s = 0; s < nsec; s++) {
            if (s == 1)
                wr(bus, B_FMI, FMI_DATSIZ, rest);
            wr(bus, B_FMI, FMI_CTRL, 3);
            if (wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000) || wait_fifo(bus))
                goto fail;
            for (unsigned k = 0; k < SECTOR / 4; k++)
                d32[s * SECTOR / 4 + k] = fifo_word(bus);
            if (s == 0)
                for (int k = 0; k < META_BYTES; k++)
                    meta[k] = meta_byte(bus);
        }
    }
    ecc_collect(bus, nsec, e);
    ce_off(bus, ce);
    clear_irqs(bus);
    return 0;
fail:
    recover(bus, ce);
    return -1;
}

/* ECC off (CFG 5): the data as 1 KB transfers, then the spare as one transfer
 * (CFG 0) -- Cascadia's h2fmi_rx_raw by PIO; unproven on the A4. */
static int read_raw(int bus, int ce, uint32_t row, uint8_t *buf, uint8_t *nstatus)
{
    uint32_t *b32 = (uint32_t *)buf;
    unsigned spare = (G.c->spare + 3) & ~3u;
    settle(bus);
    op_boundary();
    if (k48_dead)
        return -1;
    if (trace)
        printf("  RAW READ FMI%d CE%d row 0x%06x, ECC off\n", bus, ce, row);
    fmi_reset(bus);
    if (start_page_read(bus, ce, row, nstatus))
        goto fail;
    wr(bus, B_FMI, FMI_CFG, 5);
    for (unsigned s = 0; s < G.sectors; s++) {
        wr(bus, B_FMI, FMI_DATSIZ, SECTOR << 8 | 1);
        wr(bus, B_FMI, FMI_CTRL, 3);
        if (wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000) || wait_fifo(bus))
            goto fail;
        for (unsigned k = 0; k < SECTOR / 4; k++)
            b32[s * SECTOR / 4 + k] = fifo_word(bus);
    }
    wr(bus, B_FMI, FMI_CFG, 0);
    wr(bus, B_FMI, FMI_DATSIZ, (spare << 8 & 0x7fc00) | 1);
    wr(bus, B_FMI, FMI_CTRL, 3);
    if (wait_bits(bus, B_FMI, FMI_INTPND, 2, 2, 100000) || wait_fifo(bus))
        goto fail;
    for (unsigned k = 0; k < spare / 4; k++)
        b32[G.sectors * SECTOR / 4 + k] = fifo_word(bus);
    ce_off(bus, ce);
    clear_irqs(bus);
    return 0;
fail:
    recover(bus, ce);
    return -1;
}

/* ---- identification: which CEs answer, and with which chip ---------------------- */

static uint8_t ident_ids[NBUS][NCE_BUS][8];

/* RESET then READ ID on every CE in PROBE (bit = bus * 8 + CE) of both buses;
 * the CEs that answer like FMI0 CE0 make the ce-bitmap.  Sets cemap, chip_id
 * and the geometry; ident_ids keeps every answer.  0 when the chip is in the
 * table; -2 when a bus cannot be used (nothing sent to it); -1 otherwise
 * (nothing found, an unknown chip). */
static int nand_identify(uint32_t probe)
{
    static const uint8_t EMPTY0[8] = { 0 };

    identified = 0;
    cemap = 0;
    memset(ident_ids, 0, sizeof(ident_ids));
    for (int b = 0; b < NBUS; b++) {
        if (!claim(b))
            return -2;
        for (int ce = 0; ce < NCE_BUS; ce++)
            if (probe & 1u << (b * 8 + ce))
                nand_reset(b, ce);
        sleep_ms(50);
        for (int ce = 0; ce < NCE_BUS; ce++)
            if (probe & 1u << (b * 8 + ce) && nand_read_id(b, ce, ident_ids[b][ce]))
                fprintf(stderr, "k48nand: FMI%d CE%d: READ ID failed\n", b, ce);
    }
    memcpy(chip_id, ident_ids[0][0], 8);
    cemap = 0;
    for (int b = 0; b < NBUS; b++)
        for (int ce = 0; ce < NCE_BUS; ce++)
            if (probe & 1u << (b * 8 + ce) && memcmp(chip_id, EMPTY0, 8) &&
                !memcmp(ident_ids[b][ce], chip_id, 6))
                cemap |= 1u << (b * 8 + ce);
    if (!cemap || geom_for(chip_id, &G))
        return -1;
    identified = 1;
    return 0;
}

/* ---- output helpers ------------------------------------------------------------- */

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint32_t le16(const uint8_t *p)
{
    return p[0] | p[1] << 8;
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | (uint64_t)le32(p + 4) << 32;
}

#ifndef K48NAND_KERNEL
static void hexdump(const uint8_t *p, uint32_t n, uint32_t base)
{
    for (uint32_t o = 0; o < n; o += 16) {
        printf("  %04x:", base + o);
        for (uint32_t k = o; k < o + 16 && k < n; k++)
            printf(" %02x", p[k]);
        printf("  ");
        for (uint32_t k = o; k < o + 16 && k < n; k++)
            putchar(p[k] >= 0x20 && p[k] < 0x7f ? p[k] : '.');
        printf("\n");
    }
}

static const char *meta_type(uint8_t t)
{
    switch (t) {
    case 0xff: return "erased";
    case 0x10: return "user data";
    case 0x04: return "index";
    case 0x0c: return "index-block BTOC";
    case 0x08: return "BTOC";
    case 0x20: return "FTL context";
    case 0x80: return "VSVFL context";
    }
    return "?";
}

static int parse_bus_ce(char **argv, int *bus, int *ce)
{
    *bus = atoi(argv[0]);
    *ce = atoi(argv[1]);
    return ce_present(*bus, *ce) ? 0 : -1;
}

static uint32_t parse_row(const char *s)
{
    const char *c = strchr(s, ':');
    if (!c) {
        uint32_t r = strtoul(s, NULL, 0);
        if (r / G.ppb2 >= G.stride * G.c->dies || r % G.ppb2 >= G.c->ppb)
            die("row out of range");
        return r;
    }
    uint32_t blk = strtoul(s, NULL, 0), pg = strtoul(c + 1, NULL, 0);
    if (blk >= G.c->blocks || pg >= G.c->ppb)
        die("block:page out of range");
    return row_of(&G, blk, pg);
}

static int write_file(const char *name, const void *a, size_t na, const void *b, size_t nb)
{
    FILE *f = fopen(name, "wb");
    if (!f || fwrite(a, 1, na, f) != na || (nb && fwrite(b, 1, nb, f) != nb) || fclose(f)) {
        perror(name);
        return -1;
    }
    printf("wrote %s (%zu bytes)\n", name, na + nb);
    return 0;
}

/* ---- commands: hardware --------------------------------------------------------- */

static int cmd_regs(void)
{
    for (int b = 0; b < NBUS; b++) {
        printf("FMI%d gates: PMGR 0x%08x = 0x%08x (FMI%d), 0x%08x = 0x%08x (FMI%d-BCH)\n", b,
               PMGR_PA + GATE_FMI(b), pmgr_rd(GATE_FMI(b)), b, PMGR_PA + GATE_BCH(b), pmgr_rd(GATE_BCH(b)), b);
        if (!gates_on(b)) {
            printf("  not clocked: registers not read\n");
            continue;
        }
        dump_regs(b);
        uint32_t ifc = RAW(b, B_FMC, FMC_IFCTRL);
        printf("  IF_CTRL fields: dc %u rs %u rh %u ws %u wh %u (clocks - 1)%s\n", ifc >> 16 & 0xf,
               ifc >> 12 & 0xf, ifc >> 8 & 0xf, ifc >> 4 & 0xf, ifc & 0xf,
               (ifc & 0xfffff) == 0xffff || (ifc & 0xfffff) == 0xfffff ? "  <- untuned start value" :
               !(ifc & 0xfffff) ? "  <- zero: nothing set it up" : "");
    }
    return 0;
}

/* gates on, block reset with IF_CTRL kept (or 0xffff), interrupts off -- what
 * openiBoot's h2fmi_init_bus and iDroid's h2fmi_init do, minus the timing
 * computation (that needs the NAND clock; iBoot's value is kept instead) */
static int cmd_init(void)
{
    int rc = 0;
    for (int b = 0; b < NBUS; b++) {
        int on = gates_on(b);
        printf("FMI%d: gates 0x%08x 0x%08x, FMC_ON 0x%08x, IF_CTRL 0x%08x before\n", b, pmgr_rd(GATE_FMI(b)),
               pmgr_rd(GATE_BCH(b)), on ? RAW(b, B_FMC, FMC_ON) : 0, on ? RAW(b, B_FMC, FMC_IFCTRL) : 0);
        uint32_t keep = on ? RAW(b, B_FMC, FMC_IFCTRL) & 0xfffff : 0;
        if (on && RAW(b, B_FMC, FMC_ON) & 4) {
            fprintf(stderr, "k48nand: FMI%d runs DDR (FMC_ON 0x%x): not raw NAND -- left as it is\n",
                    b, RAW(b, B_FMC, FMC_ON));
            flash_ppn = 1;
            rc = 3;
            continue;
        }
        if (!lock_bus(b)) {
            rc = 1;
            continue;
        }
        printf("  clock gates on (gates 0x%x, 0x%x)\n", 0x27 + 2 * b, 0x28 + 2 * b);
        if (gate_set_on(GATE_FMI(b)) || gate_set_on(GATE_BCH(b))) {
            rc = 1;
            continue;
        }
        timing[b] = keep ? keep : 0xffff;
        printf("  timing to restore: 0x%05x (%s)\n", timing[b], keep ? "what iBoot left, kept" :
               "untuned start value; nothing had set it");
        fmi_reset(b);
        printf("  interrupts off and cleared\n");
        clear_irqs(b);
        wr(b, B_ECC, ECC_MASK, 0);
    }
    return rc;
}

static int cmd_flash(void)
{
    for (int b = 0; b < NBUS; b++)
        if (!claim(b)) {
            printf("%s\n", flash_ppn ? "ppn" : "unknown");
            return flash_ppn ? 3 : 1;
        }
    printf("raw\n");
    return 0;
}

static const char *vendor_name(uint8_t v)
{
    switch (v) {
    case 0xec: return "Samsung";
    case 0x98: return "Toshiba";
    case 0x2c: return "Micron";
    case 0x45: return "SanDisk";
    case 0xad: return "Hynix";
    }
    return "?";
}

/* geometry, page format and board row for a chip ID and ce-bitmap; no hardware */
static int print_geometry(const uint8_t *id, uint32_t map)
{
    struct geom g;
    if (geom_for(id, &g)) {
        printf("chip %02x %02x %02x %02x is NOT in the iPad 1 chip table\n", id[0], id[1], id[2], id[3]);
        return 1;
    }
    const struct chip *c = g.c;
    printf("%s %02x %02x %02x %02x, chip row %d:\n", vendor_name(id[0]), id[0], id[1], id[2], id[3],
           (int)(c - CHIPS));
    printf("  %u blocks/CE, %u pages/block, %u + %u bytes/page, %u bank(s)/CE, bbt-format %u, +0x10 = %u\n",
           c->blocks, c->ppb, c->page, c->spare, c->dies, c->bbt, c->req);
    printf("  rows: block b, page p -> ((b / %u) * %u + b %% %u) * %u + p\n", g.bpd, g.stride, g.bpd, g.ppb2);
    printf("  ECC: %u sectors of %u, (%u - %u) / %u = %u spare bytes each -> %u bits, %u parity bytes\n",
           g.sectors, SECTOR, c->spare, META_BYTES, g.sectors, (c->spare - META_BYTES) / g.sectors, g.ecc_bits,
           g.parity);
    printf("  page on flash (inferred): [1024 + 10 meta + %u] + %u x [1024 + %u] = %u of %u bytes\n",
           g.parity, g.sectors - 1, g.parity, g.sectors * (SECTOR + g.parity) + META_BYTES, c->page + c->spare);
    printf("  FMI_CFG 0x%02x, FMI_DATSIZ 0x%08x, ECC_CFG 0x%08x (read threshold %d; t+1 would be 0x%08x)\n",
           g.cfg, g.datsiz, g.ecc_cfg, ecc_thr < 0 ? (int)g.ecc_bits + 1 : ecc_thr, ecc_cfg_a4(g.ecc_bits + 1));
    printf("  raw read: %u x 1 KB (FMI_DATSIZ 0x%05x) + spare %u (FMI_DATSIZ 0x%05x)\n", g.sectors,
           SECTOR << 8 | 1, c->spare, (((c->spare + 3) & ~3u) << 8 & 0x7fc00) | 1);
    int ng, per, n = popcount32(map);
    const struct board *bd = board_for(id, map, &ng, &per);
    printf("ce-bitmap 0x%04x: %d CEs, %d CE group(s) of %d (openiBoot board ID)\n", map, n, ng, per);
    if (ng < 0) {
        printf("  \"Chip IDs not symmetric\": no board row\n");
        return 1;
    }
    if (!bd) {
        printf("  no board row for this chip and CE layout\n");
        return 1;
    }
    int bpc = vsvfl_banks(bd->vendor);
    printf("board row: vendor-type 0x%06x -> VSVFL %d bank(s) per CE; timing requirement bytes", bd->vendor, bpc);
    for (int i = 0; i < 8; i++)
        printf(" %02x", bd->t[i]);
    printf("\n");
    unsigned ppsb = c->ppb * n * bpc;
    printf("VSVFL: %d CEs x %d = %d banks, superblock = %u pages = %u MB; YAFTL BTOC %u page(s) per "
           "superblock, LPN = %u bytes\n", n, bpc, n * bpc, ppsb, ppsb * (c->page >> 10) >> 10,
           btoc_pages(ppsb, c->page), c->page);
    printf("  data capacity %llu MB\n", (unsigned long long)c->blocks * c->ppb * c->page * n >> 20);
    printf("virtual CEs:");
    for (int k = 0, v = 0; k < 8; k++)
        for (int b = 0; b < NBUS; b++)
            if (map & 1u << (b * 8 + k))
                printf(" v%d=FMI%d:CE%d", v++, b, k);
    printf("\n");
    return 0;
}

static int cmd_geom(int argc, char **argv)
{
    uint32_t idw = argc > 0 ? strtoul(argv[0], NULL, 16) : 0x2c680446u;
    uint32_t map = argc > 1 ? strtoul(argv[1], NULL, 0) : 0x505;
    uint8_t id[4] = { idw >> 24, idw >> 16, idw >> 8, idw };
    return print_geometry(id, map);
}

static int cmd_id(void)
{
    static const uint8_t EMPTY0[8] = { 0 }, EMPTY1[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0 };
    uint32_t probe = getenv("K48NAND_CEMAP") ? strtoul(getenv("K48NAND_CEMAP"), NULL, 0) : 0xffff;

    if (nand_identify(probe) == -2)
        return 1;
    for (int b = 0; b < NBUS; b++)
        printf("FMI%d: IF_CTRL 0x%05x\n", b, timing[b]);
    printf("\nchip IDs (READ ID 90/00, 8 bytes; reference = FMI0 CE0):\n");
    for (int b = 0; b < NBUS; b++)
        for (int ce = 0; ce < NCE_BUS; ce++) {
            const uint8_t *id = ident_ids[b][ce];
            const char *what;
            if (!(probe & 1u << (b * 8 + ce)))
                what = "not probed";
            else if (cemap & 1u << (b * 8 + ce)) {
                what = "present";
            } else if (!memcmp(id, EMPTY0, 6) || !memcmp(id, EMPTY1, 6)) {
                what = "nothing";
            } else {
                what = "mismatched -- ignored";
            }
            printf("  FMI%d CE%d: %02x %02x %02x %02x %02x %02x %02x %02x  %s\n", b, ce, id[0], id[1], id[2],
                   id[3], id[4], id[5], id[6], id[7], what);
        }
    printf("ce-bitmap 0x%04x (bit = bus * 8 + CE; iOS's device tree says 0x505 on this unit)\n", cemap);
    if (!cemap) {
        printf("no NAND found\n");
        return 1;
    }
    save_state();
    printf("saved to %s\n\n", state_file());
    return print_geometry(chip_id, cemap);
}

static int vce0(int *bus, int *ce)
{
    for (int k = 0; k < 8; k++)
        for (int b = 0; b < NBUS; b++)
            if (cemap & 1u << (b * 8 + k)) {
                *bus = b;
                *ce = k;
                return 0;
            }
    return -1;
}

static void print_meta(const uint8_t *raw, uint32_t row, int erased)
{
    uint8_t m[META_BYTES];
    printf("metadata (10 bytes, as read):");
    for (int i = 0; i < META_BYTES; i++)
        printf(" %02x", raw[i]);
    printf("\n");
    if (erased) {
        printf("  erased page: not unwhitened\n");
        return;
    }
    if (unwhiten) {
        meta_unwhiten(raw, m, row);
        printf("unwhitened (XOR T[(0x%06x + i) & 0xff]):", row);
        for (int i = 0; i < META_BYTES; i++)
            printf(" %02x", m[i]);
        printf("\n");
    } else {
        memcpy(m, raw, META_BYTES);
    }
    printf("  lpn 0x%08x  usn 0x%08x  byte8 0x%02x  type 0x%02x (%s)\n", le32(m), le32(m + 4), m[8], m[9],
           meta_type(m[9]));
}

static int cmd_read(int argc, char **argv)
{
    static uint8_t data[MAX_PAGE] __attribute__((aligned(8))), dec[MAX_PAGE];
    uint8_t meta[META_BYTES], m[META_BYTES], nst = 0;
    int bus, ce, sector_mode = 0;
    const char *key = "auto", *out = NULL, *outd = NULL;
    struct eccres e;

    if (argc < 3 || load_state() || parse_bus_ce(argv, &bus, &ce))
        return 1;
    uint32_t row = parse_row(argv[2]);
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "-s"))
            sector_mode = 1;
        else if (!strcmp(argv[i], "-k") && i + 1 < argc)
            key = argv[++i];
        else if (!strcmp(argv[i], "-o") && i + 1 < argc)
            out = argv[++i];
        else if (!strcmp(argv[i], "-O") && i + 1 < argc)
            outd = argv[++i];
        else
            die("read: unknown option");
    }
    if (!claim(bus))
        return 1;
    if (read_page(bus, ce, row, data, meta, sector_mode, G.sectors, &e, &nst))
        return 1;
    printf("\nFMI%d CE%d row 0x%06x (block %u page %u), NAND status 0x%02x\n", bus, ce, row,
           row / G.ppb2 / G.stride * G.bpd + row / G.ppb2 % G.stride, row % G.ppb2, nst);
    ecc_print(&e);
    print_meta(meta, row, e.status == 2);
    printf("data as read, first 256 bytes:\n");
    hexdump(data, 256, 0);

    if (unwhiten)
        meta_unwhiten(meta, m, row);
    else
        memcpy(m, meta, META_BYTES);
    const uint32_t *k = NULL;
    uint32_t seed = 0;
    if (!strcmp(key, "auto")) {
        if (e.status != 2)
            k = m[9] == 0x10 ? DK_USER : DK_META, seed = m[9] == 0x10 ? le32(m) : row;
    } else if (!strcmp(key, "meta")) {
        k = DK_META, seed = row;
    } else if (!strncmp(key, "user:", 5)) {
        k = DK_USER, seed = strtoul(key + 5, NULL, 0);
    } else if (strcmp(key, "none")) {
        die("-k auto | none | meta | user:LPN");
    }
    if (k) {
        aesf_cbc(k, seed, data, dec, G.c->page);
        printf("data after AES-128-CBC decrypt (%s key, IV from 0x%x, LFSR 0x%08x), first 256 bytes:\n",
               k == DK_USER ? "USER" : "META", seed, iv_poly);
        hexdump(dec, 256, 0);
        if (iv_depends(seed)) {
            uint8_t alt[16];
            aesf_cbc_p(k, seed, iv_poly == POLY_A ? POLY_B : POLY_A, data, alt, 16);
            printf("first 16 bytes with the other LFSR constant 0x%08x (only they depend on it):\n",
                   iv_poly == POLY_A ? POLY_B : POLY_A);
            hexdump(alt, 16, 0);
        } else {
            printf("(seed 0x%x has its low 4 bits clear: both LFSR constants give the same IV)\n", seed);
        }
    }
    if (out && write_file(out, data, G.c->page, meta, META_BYTES))
        return 1;
    if (outd && k && write_file(outd, dec, G.c->page, NULL, 0))
        return 1;
    return e.status > 0 ? 0 : 1;
}

static int cmd_raw(int argc, char **argv)
{
    static uint8_t buf[MAX_PAGE + MAX_SPARE] __attribute__((aligned(8)));
    uint8_t nst = 0;
    int bus, ce;
    if (argc < 3 || load_state() || parse_bus_ce(argv, &bus, &ce))
        return 1;
    uint32_t row = parse_row(argv[2]);
    if (!claim(bus))
        return 1;
    if (read_raw(bus, ce, row, buf, &nst))
        return 1;
    printf("\nFMI%d CE%d row 0x%06x raw (no ECC), NAND status 0x%02x; first sector + spare:\n", bus, ce, row, nst);
    hexdump(buf, 0x440, 0);
    printf("  ...\n");
    hexdump(buf + G.c->page, G.c->spare, G.c->page);
    if (argc > 3)
        return write_file(argv[3], buf, G.c->page + G.c->spare, NULL, 0) ? 1 : 0;
    return 0;
}

static uint64_t fnv1a64(uint64_t h, const uint8_t *p, size_t n)
{
    while (n--)
        h = (h ^ *p++) * 0x100000001b3ull;
    return h;
}

/* Per-block summary for comparing two full reads: page counts by ECC verdict,
 * the most bits corrected in a page, and a hash of each page's verdict and, for
 * a page ECC read correctly, its corrected data and metadata (an uncorrectable
 * page's bytes are noise). Corrected-bit counts vary between reads and are
 * not hashed. */
static void scan_hash_block(int bus, int ce, uint32_t blk, uint8_t *data, uint8_t *meta)
{
    unsigned n[4] = { 0, 0, 0, 0 }, maxbits = 0;    /* ok, erased, uncorrectable, bus failure */
    uint64_t h = 0xcbf29ce484222325ull;
    struct eccres e;
    uint8_t nst;

    for (uint32_t pg = 0; pg < G.c->ppb; pg++) {
        uint32_t row = row_of(&G, blk, pg);
        uint8_t v;
        if (read_page(bus, ce, row, data, meta, 0, G.sectors, &e, &nst))
            v = 3;
        else
            v = e.status == 1 ? 0 : e.status == 2 ? 1 : 2;
        n[v]++;
        h = fnv1a64(h, &v, 1);
        if (v == 0) {
            h = fnv1a64(h, data, G.c->page);
            h = fnv1a64(h, meta, META_BYTES);
            if ((unsigned)e.maxfix > maxbits)
                maxbits = e.maxfix;
        }
    }
    printf("%5u ok %3u erased %3u uecc %3u fail %3u maxbits %2u hash %016llx\n", blk, n[0], n[1], n[2], n[3],
           maxbits, (unsigned long long)h);
    fflush(stdout);
}

/*
 * backup BUS CE FIRSTBLOCK NBLOCKS: every page of the range to standard
 * output, for a copy kept off the device.  Header (little-endian): "K48BKUP1",
 * chip ID (8), ce-bitmap u32, bus u8, CE u8, 2 zero bytes, first block u32,
 * blocks u32, pages per block u32, page bytes u32, metadata bytes u32.  Then
 * per page, in order: status u8 (0 read by ECC, 1 erased, 2 uncorrectable,
 * 3 bus failure), corrected bits u8, the metadata as stored (whitened), and
 * for status 0 the corrected page data.  Read-only, like every command here.
 */
static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = v;
    p[1] = v >> 8;
    p[2] = v >> 16;
    p[3] = v >> 24;
}

static int cmd_backup(int argc, char **argv)
{
    static uint8_t data[MAX_PAGE] __attribute__((aligned(8))), obuf[1 << 20];
    uint8_t meta[META_BYTES], hdr[48], rec[2], nst;
    struct eccres e;
    int bus, ce;

    if (argc < 4 || load_state() || parse_bus_ce(argv, &bus, &ce))
        die("backup BUS CE FIRSTBLOCK NBLOCKS");
    uint32_t first = strtoul(argv[2], NULL, 0), n = strtoul(argv[3], NULL, 0);
    if (first + n > G.c->blocks || !n)
        die("backup: block range past the end of the CE");
    if (!claim(bus))
        return 1;
    trace = 0;
    setvbuf(stdout, (char *)obuf, _IOFBF, sizeof(obuf));
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "K48BKUP1", 8);
    memcpy(hdr + 8, chip_id, 8);
    put_le32(hdr + 16, cemap);
    hdr[20] = bus;
    hdr[21] = ce;
    put_le32(hdr + 24, first);
    put_le32(hdr + 28, n);
    put_le32(hdr + 32, G.c->ppb);
    put_le32(hdr + 36, G.c->page);
    put_le32(hdr + 40, META_BYTES);
    if (fwrite(hdr, 1, sizeof(hdr), stdout) != sizeof(hdr))
        return 1;
    uint64_t t0 = now_us();
    unsigned counts[4] = { 0, 0, 0, 0 };
    for (uint32_t blk = first; blk < first + n; blk++) {
        for (uint32_t pg = 0; pg < G.c->ppb; pg++) {
            uint32_t row = row_of(&G, blk, pg);
            if (read_page(bus, ce, row, data, meta, 0, G.sectors, &e, &nst)) {
                rec[0] = 3;
                rec[1] = 0;
                memset(meta, 0, META_BYTES);
            } else {
                rec[0] = e.status == 1 ? 0 : e.status == 2 ? 1 : 2;
                rec[1] = e.status == 1 ? (uint8_t)e.maxfix : 0;
            }
            counts[rec[0]]++;
            if (fwrite(rec, 1, 2, stdout) != 2 || fwrite(meta, 1, META_BYTES, stdout) != META_BYTES ||
                (rec[0] == 0 && fwrite(data, 1, G.c->page, stdout) != G.c->page)) {
                fprintf(stderr, "k48nand: backup: output failed at block %u page %u\n", blk, pg);
                return 1;
            }
        }
        if (!((blk - first + 1) & 255))
            fprintf(stderr, "k48nand: backup FMI%d CE%d: %u / %u blocks, %u s\n", bus, ce, blk - first + 1, n,
                    ms_since(t0) / 1000);
    }
    if (fflush(stdout))
        return 1;
    fprintf(stderr, "k48nand: backup FMI%d CE%d blocks %u..%u: %u ok, %u erased, %u uncorrectable, %u bus "
            "failures, %u s\n", bus, ce, first, first + n - 1, counts[0], counts[1], counts[2], counts[3],
            ms_since(t0) / 1000);
    return counts[3] ? 1 : 0;
}

static int cmd_scan(int argc, char **argv)
{
    static uint8_t data[MAX_PAGE] __attribute__((aligned(8)));
    uint8_t meta[META_BYTES], m[META_BYTES], nst;
    int bus, ce, mode = 0;      /* 0 page mode, 1 sector mode, 2 sector 0 only, 3 block hashes */
    struct eccres e;
    char eb[16];

    if (argc < 4 || load_state() || parse_bus_ce(argv, &bus, &ce))
        return 1;
    uint32_t first = strtoul(argv[2], NULL, 0), n = strtoul(argv[3], NULL, 0);
    trace = 0;
    for (int i = 4; i < argc; i++)
        if (!strcmp(argv[i], "-1"))
            mode = 2;
        else if (!strcmp(argv[i], "-s"))
            mode = 1;
        else if (!strcmp(argv[i], "-v"))
            trace = 1;
        else if (!strcmp(argv[i], "-h"))
            mode = 3;
        else
            die("scan: options are -1 (sector 0 only), -s (sector mode), -h (one hash line per block), -v (trace)");
    if (first + n > G.c->blocks || !n)
        die("scan: block range past the end of the CE");
    if (!claim(bus))
        return 1;
    printf("# FMI%d CE%d blocks %u..%u, %s; metadata %s\n# block page row ecc meta(raw) | lpn usn b8 type\n",
           bus, ce, first, first + n - 1,
           mode == 3 ? "block hashes" : mode == 2 ? "sector 0 only" : mode ? "sector mode" : "page mode",
           unwhiten ? "unwhitened" : "as read");
    uint64_t t0 = now_us();
    if (mode == 3) {
        for (uint32_t blk = first; blk < first + n; blk++)
            scan_hash_block(bus, ce, blk, data, meta);
        fprintf(stderr, "k48nand: %u pages in %.1f s\n", n * G.c->ppb, (now_us() - t0) / 1e6);
        return 0;
    }
    for (uint32_t blk = first; blk < first + n; blk++)
        for (uint32_t pg = 0; pg < G.c->ppb; pg++) {
            uint32_t row = row_of(&G, blk, pg);
            if (read_page(bus, ce, row, data, meta, mode != 0, mode == 2 ? 1 : G.sectors, &e, &nst)) {
                printf("%5u %3u 0x%06x FAIL\n", blk, pg, row);
                continue;
            }
            if (unwhiten && e.status != 2)
                meta_unwhiten(meta, m, row);
            else
                memcpy(m, meta, META_BYTES);
            printf("%5u %3u 0x%06x %-6s ", blk, pg, row, ecc_short(&e, eb));
            for (int i = 0; i < META_BYTES; i++)
                printf("%02x", meta[i]);
            if (e.status == 2)
                printf(" | erased\n");
            else
                printf(" | %08x %08x %02x %02x %s\n", le32(m), le32(m + 4), m[8], m[9], meta_type(m[9]));
        }
    fprintf(stderr, "k48nand: %u pages in %.1f s\n", n * G.c->ppb, (now_us() - t0) / 1e6);
    return 0;
}

/* Special pages: blocks from the top of virtual CE 0 down to 96% of 2^floor(log2
 * blocks) (Cascadia's range, iBEC's on the A5; iphone-dataprotection searches the
 * top 1% from the last page down).  Page 0 of each block, or every page with -a.
 * The tag is in the first 16 bytes: plain = data whitening off; else under the
 * META key with IV = row, and when the row's low 4 bits are set the two LFSR
 * constants give different first blocks, so the hit tells which one is right. */
static int cmd_sig(int argc, char **argv)
{
    static uint8_t data[MAX_PAGE] __attribute__((aligned(8))), dec[MAX_PAGE];
    static const char *const TAGS[] = { "NANDDRIVERSIGN", "DEVICEUNIQUEINFO", "DIAGCONTROLINFO", "DEVICEINFOBBT" };
    uint8_t meta[META_BYTES], nst;
    struct eccres e;
    char eb[16];
    int bus, ce, found = 0, all = argc > 0 && !strcmp(argv[0], "-a");
    unsigned votes[2] = { 0, 0 }, indep = 0;

    if (load_state() || vce0(&bus, &ce) || !claim(bus))
        return 1;
    trace = trace > 1;
    unsigned lg = 0;
    while (1u << (lg + 1) <= G.c->blocks)
        lg++;
    unsigned low = (96u << lg) / 100;
    printf("virtual CE 0 = FMI%d CE%d, blocks %u down to %u, %s\n", bus, ce, G.c->blocks - 1, low,
           all ? "every page" : "page 0 of each");
    for (unsigned blk = G.c->blocks - 1; blk >= low && blk < G.c->blocks; blk--)
        for (unsigned pg = 0; pg < (all ? G.c->ppb : 1u); pg++) {
            uint32_t row = row_of(&G, blk, pg);
            if (read_page(bus, ce, row, data, meta, 0, G.sectors, &e, &nst) || e.status == 2)
                continue;
            for (size_t t = 0; t < sizeof(TAGS) / sizeof(TAGS[0]); t++) {
                int plain = !strncmp((char *)data, TAGS[t], 16), hit[2];
                const uint8_t *p = data;
                for (int c = 0; c < 2; c++) {
                    aesf_cbc_p(DK_META, row, c ? POLY_B : POLY_A, data, dec, 16);
                    hit[c] = !strncmp((char *)dec, TAGS[t], 16);
                }
                if (!plain && !hit[0] && !hit[1])
                    continue;
                found++;
                if (!plain) {
                    aesf_cbc_p(DK_META, row, hit[0] ? POLY_A : POLY_B, data, dec, G.c->page);
                    p = dec;
                    if (!iv_depends(row))
                        indep++;
                    else
                        votes[0] += hit[0], votes[1] += hit[1];
                }
                printf("block %u page %u row 0x%06x: %s, %s (ECC %s); payload length %u, payload u32:", blk, pg,
                       row, TAGS[t], plain ? "PLAIN -> data whitening off" : "under META-key AES -> data whitening on",
                       ecc_short(&e, eb), le32(p + 0x34));
                for (int i = 0; i < 4; i++)
                    printf(" %08x", le32(p + 0x38 + 4 * i));
                printf("\n");
                if (!plain)
                    printf("  IV LFSR: 0x%08x %s, 0x%08x %s%s\n", POLY_A, hit[0] ? "decrypts" : "fails", POLY_B,
                           hit[1] ? "decrypts" : "fails",
                           iv_depends(row) ? "" : " (row's low 4 bits clear: this page cannot tell them apart)");
                if (t == 0)
                    printf("  signature 0x%08x, flags 0x%08x: metadata whitening %s, VFL type '%c'\n",
                           le32(p + 0x38), le32(p + 0x3c), le32(p + 0x3c) & 0x10000 ? "ON" : "off", p[0x39]);
            }
        }
    printf("%d special page(s) found; IV LFSR votes: 0x%08x %u, 0x%08x %u, %u page(s) that cannot tell\n", found,
           POLY_A, votes[0], POLY_B, votes[1], indep);
    if (found && !all && !votes[0] && !votes[1])
        printf("  every hit was IV-independent: `k48nand vfl` settles the constant (context copies at pages 8, 24 ...)\n");
    return found ? 0 : 1;
}
#endif /* !K48NAND_KERNEL: output helpers and the hardware commands */

/* ---- VSVFL ------------------------------------------------------------------------ */

/* YAFTL page types are flags (openiBoot yaftl_common.h); iOS tests them with
 * masks, and pages carry more than one: compare with masks only. */
#define T_INDEX         0x04
#define T_BTOC          0x08    /* closed: the superblock's BTOC pages */
#define T_USER          0x10    /* user data (LBN) */
#define IS_USER(t)      (((t) & (T_USER | T_INDEX)) == T_USER)

static unsigned NCE, BPC, TB, PPSB, NSB, NBTOC;
static uint32_t VENDOR;
static int vce_bus[16], vce_ce[16];

static int vsvfl_setup(void)
{
    int ng, per;
    NCE = 0;
    for (int k = 0; k < NCE_BUS; k++)
        for (int b = 0; b < NBUS; b++)
            if (cemap & 1u << (b * 8 + k)) {
                vce_bus[NCE] = b;
                vce_ce[NCE] = k;
                NCE++;
            }
    const struct board *bd = board_for(chip_id, cemap, &ng, &per);
    if (!bd) {
        fprintf(stderr, "k48nand: no board row for this chip and ce-bitmap 0x%04x\n", cemap);
        return -1;
    }
    VENDOR = bd->vendor;
    BPC = vsvfl_banks(VENDOR);
    switch (VENDOR) {
    case 0x100014: case 0x120014: case 0x150011: case 0x010001:
        break;
    default:
        fprintf(stderr, "k48nand: VSVFL vendor type 0x%06x: block conversion not known\n", VENDOR);
        return -1;
    }
    TB = NCE * BPC;
    PPSB = G.c->ppb * TB;
    NSB = G.c->blocks / BPC;
    NBTOC = btoc_pages(PPSB, G.c->page);
    return 0;
}

/* (bank within the CE, virtual block) -> physical block on the CE: for
 * 0x100014/0x120014/0x150011 even blocks are bank 0, odd bank 1 (Cascadia's
 * conv; iphone-dataprotection's virtual_to_physical_150011 for 0x120014) */
static uint32_t conv(uint32_t sub, uint32_t vblock)
{
    if (VENDOR == 0x010001)
        return vblock;
    return 2 * vblock + (sub & 1);
}

static uint8_t pdata[MAX_PAGE] __attribute__((aligned(8)));

#ifdef K48NAND_FAKE_FLASH
/* host tests: a model of the flash, its metadata stored unwhitened */
static int fake_read_phys(int vce, uint32_t row, uint8_t *data, uint8_t m[META_BYTES]);
#endif

/* status 1 ok, 2 erased, < 0 unreadable; m = unwhitened metadata */
static int read_phys(int vce, uint32_t row, uint8_t *data, uint8_t m[META_BYTES])
{
#ifdef K48NAND_FAKE_FLASH
    return fake_read_phys(vce, row, data, m);
#endif
    struct eccres e;
    uint8_t raw[META_BYTES], nst;
    if (read_page(vce_bus[vce], vce_ce[vce], row, data, raw, 0, G.sectors, &e, &nst))
        return -1;
    if (e.status == 2)
        memset(m, 0xff, META_BYTES);
    else if (unwhiten)
        meta_unwhiten(raw, m, row);
    else
        memcpy(m, raw, META_BYTES);
    return e.status;
}

#define VFL_MAPN        820

static struct vfl {
    uint16_t map[VFL_MAPN];
    unsigned nmap, nres, usable, pool, nrep;
    uint32_t usn, blk, page;
    uint32_t usn_inc;           /* the newest context of all CEs (the highest) holds YAFTL's list */
    uint16_t ctrl[3];
} V[16];

static unsigned poly_votes[2], poly_indep;

static int vfl_ctx_ok(const uint8_t *c)
{
    uint32_t sum = 0, x = 0;
    for (int i = 0; i < 510; i++) {
        uint32_t w = le32(c + 4 * i);
        sum += w;
        x ^= w;
    }
    return le32(c + 0x7f8) == sum + 0xaabbccddu && le32(c + 0x7fc) == (x ^ 0xaabbccddu);
}

/* A context page under the META key, IV = row: 1 when it checksums with the
 * current LFSR constant, 2 with the other one only, 0 neither.  Every
 * IV-dependent row votes. */
static int ctx_decrypt(uint32_t row, const uint8_t *in, uint8_t *out)
{
    uint32_t other = iv_poly == POLY_A ? POLY_B : POLY_A;
    int ok[2];
    aesf_cbc_p(DK_META, row, iv_poly, in, out, 0x800);
    ok[0] = vfl_ctx_ok(out);
    if (!iv_depends(row)) {
        poly_indep += ok[0];
        return ok[0];
    }
    aesf_cbc_p(DK_META, row, other, in, out, 0x800);
    ok[1] = vfl_ctx_ok(out);
    if (ok[0] || ok[1]) {
        poly_votes[iv_poly == POLY_B] += ok[0];
        poly_votes[other == POLY_B] += ok[1];
    }
    if (ok[0])
        aesf_cbc_p(DK_META, row, iv_poly, in, out, 0x800);
    return ok[0] ? 1 : ok[1] ? 2 : 0;
}

/* page 0 of blocks 0..199: the first context page names the 4 context blocks; the
 * current one has the smallest non-zero usn on its page 0; in it, sets of 8 copies
 * at pages 0, 8, 16 ..., the last readable set is the newest.  Every copy in a set
 * is decrypted (not just the first) so pages 1-7 vote on the IV constant. */
static int vfl_load(int vce, int verbose)
{
    static uint8_t ctx[MAX_PAGE], best[0x800];
    uint8_t m[META_BYTES];
    uint32_t row, first = 0, cb[4], cur = 0, usn = NONE;
    int found_first = 0, have_cur = 0;
    struct vfl *v = &V[vce];

    for (uint32_t blk = 0; blk < 200 && !found_first; blk++) {
        row = row_of(&G, blk, 0);
        if (read_phys(vce, row, pdata, m) == 1 && m[8] == 0 && m[9] == 0x80 && ctx_decrypt(row, pdata, ctx)) {
            first = blk;
            found_first = 1;
        }
    }
    if (!found_first) {
        fprintf(stderr, "k48nand: vCE %d: no VSVFL context page in blocks 0-199\n", vce);
        return -1;
    }
    for (int i = 0; i < 4; i++) {
        cb[i] = le16(ctx + 0x68e + 2 * i);
        if (cb[i] >= G.c->blocks)
            continue;
        if (read_phys(vce, row_of(&G, cb[i], 0), pdata, m) == 1 && m[9] == 0x80 && le32(m) && le32(m) <= usn) {
            usn = le32(m);
            cur = cb[i];
            have_cur = 1;
        }
    }
    if (!have_cur) {
        fprintf(stderr, "k48nand: vCE %d: none of the context blocks %u %u %u %u is readable (first context "
                "page in block %u)\n", vce, cb[0], cb[1], cb[2], cb[3], first);
        return -1;
    }
    int have = 0;
    for (uint32_t set = 0; set < G.c->ppb; set += 8) {
        int erased = 0, good = 0;
        for (uint32_t pg = set; pg < set + 8 && pg < G.c->ppb; pg++) {
            row = row_of(&G, cur, pg);
            int st = read_phys(vce, row, pdata, m);
            if (st == 2) {
                erased = pg == set;
                break;
            }
            if (st != 1 || m[9] != 0x80 || !ctx_decrypt(row, pdata, ctx))
                continue;
            if (!good) {
                memcpy(best, ctx, 0x800);
                v->page = pg;
            }
            good = have = 1;
        }
        if (erased)
            break;
    }
    if (!have) {
        fprintf(stderr, "k48nand: vCE %d: no good copy in context block %u\n", vce, cur);
        return -1;
    }
    v->usn = usn;
    v->usn_inc = le32(best);
    v->blk = cur;
    v->usable = le16(best + 0x696);
    v->pool = le16(best + 0x698);
    for (int i = 0; i < 3; i++)
        v->ctrl[i] = le16(best + 0x69a + 2 * i);
    if (le32(best + 8) != 2 || v->pool > G.c->blocks / BPC || v->usable > v->pool) {
        fprintf(stderr, "k48nand: vCE %d: context FTL type %u, usable %u, pool start %u: not YAFTL as known\n", vce,
                le32(best + 8), v->usable, v->pool);
        return -1;
    }
    v->nres = G.c->blocks / BPC - v->pool;
    v->nmap = v->nres * BPC < VFL_MAPN ? v->nres * BPC : VFL_MAPN;
    v->nrep = 0;
    for (unsigned i = 0; i < v->nmap; i++) {
        v->map[i] = le16(best + 0x26 + 2 * i);
        v->nrep += v->map[i] < G.c->blocks;
    }
    if (verbose) {
        printf("vCE %d (FMI%d CE%d): first context page in block %u; current block %u page %u (usn 0x%x; blocks "
               "%u %u %u %u)\n", vce, vce_bus[vce], vce_ce[vce], first, v->blk, v->page, v->usn, cb[0], cb[1],
               cb[2], cb[3]);
        printf("  usn_inc 0x%x, version 0x%x, vendor 0x%x, usable %u, pool from %u (%u per bank), FTL control "
               "blocks %u %u %u, %u block(s) replaced:", le32(best), le32(best + 0x7f4), le32(best + 0x6da),
               v->usable, v->pool, v->nres, v->ctrl[0], v->ctrl[1], v->ctrl[2], v->nrep);
        for (unsigned i = 0; i < v->nmap; i++)
            if (v->map[i] < G.c->blocks)
                printf(" %u->%u", v->map[i], conv(i / v->nres, v->pool + i % v->nres));
        printf("\n");
    }
    return 0;
}

static int vfl_open(int verbose)
{
    unsigned usable = NONE;
    poly_votes[0] = poly_votes[1] = poly_indep = 0;
    for (unsigned c = 0; c < NCE; c++) {
        if (vfl_load(c, verbose))
            return -1;
        if (V[c].usable < usable)
            usable = V[c].usable;
    }
    NSB = usable;
    fprintf(stderr, "k48nand: IV LFSR votes from VSVFL context pages: 0x%08x %u, 0x%08x %u (%u IV-independent)\n",
            POLY_A, poly_votes[0], POLY_B, poly_votes[1], poly_indep);
    int want = poly_votes[1] > poly_votes[0] ? 1 : poly_votes[0] > poly_votes[1] ? 0 : -1;
    if (want >= 0 && (want ? POLY_B : POLY_A) != iv_poly) {
        if (iv_poly_forced) {
            fprintf(stderr, "k48nand: the contexts say 0x%08x, but -I forced 0x%08x: keeping it\n",
                    want ? POLY_B : POLY_A, iv_poly);
        } else {
            iv_poly = want ? POLY_B : POLY_A;
            fprintf(stderr, "k48nand: switching the IV LFSR constant to 0x%08x\n", iv_poly);
        }
    }
    if (want < 0)
        fprintf(stderr, "k48nand: the IV constant is not settled by these contexts; using 0x%08x\n", iv_poly);
    return 0;
}

static uint32_t remap(int vce, uint32_t pblk)
{
    const struct vfl *v = &V[vce];
    for (unsigned i = 0; i < v->nmap; i++)
        if (v->map[i] == pblk)
            return conv(i / v->nres, v->pool + i % v->nres);
    return pblk;
}

/* vpn -> (virtual CE, row) */
static void vpn_loc(uint32_t vpn, int *vce, uint32_t *row)
{
    uint32_t vblock = vpn / PPSB, off = vpn % PPSB;
    uint32_t vbank = off % TB, vpage = off / TB;
    *vce = vbank % NCE;
    *row = row_of(&G, remap(*vce, conv(vbank / NCE, vblock)), vpage);
}

/* vpn's read armed, and next's when it is on the other bus */
static void read_ahead_vpn(uint32_t vpn, uint32_t next)
{
#ifndef K48NAND_FAKE_FLASH
    int a, b;
    uint32_t ra, rb;
    if (vpn == NONE || next == NONE)
        return;
    vpn_loc(vpn, &a, &ra);
    vpn_loc(next, &b, &rb);
    if (vce_bus[a] == vce_bus[b])
        return;
    read_ahead(vce_bus[a], vce_ce[a], ra);
    read_ahead(vce_bus[b], vce_ce[b], rb);
#endif
}

#define SEQ_WINDOW      6       /* the page about to be read and the five after it */

/* The pipeline fed with the pages about to be read, in their order: on each bus
 * up to the first one its queue does not take.  Then a bus with nothing in
 * transfer starts its head. */
static void pipe_feed(const uint32_t *vpn, const uint32_t *lpn, int n)
{
#ifndef K48NAND_FAKE_FLASH
    int full[NBUS] = { 0 };
    for (int b = 0; b < NBUS; b++)
        pipe_ripe(b);
    for (int i = 0; i < n; i++) {
        int vce;
        uint32_t row;
        if (vpn[i] == NONE)
            continue;
        vpn_loc(vpn[i], &vce, &row);
        if (!full[vce_bus[vce]] && !pipe_add(vce_bus[vce], vce_ce[vce], row, lpn[i]))
            full[vce_bus[vce]] = 1;
    }
    for (int b = 0; b < NBUS; b++)
        if (seq_on())
            pipe_start(b, 0);
#endif
}

/* vpn, which read_ahead_vpn may have armed, holds this LPN: the DMA engine
 * may decrypt it on its way */
static void want_ahead_vpn(uint32_t vpn, uint32_t lpn)
{
    int a;
    uint32_t r;
    if (vpn == NONE)
        return;
    vpn_loc(vpn, &a, &r);
    k48dma_want_ahead(vce_bus[a], vce_ce[a], r, DK_USER, lpn);
}

static int read_vpn(uint32_t vpn, uint8_t *data, uint8_t m[META_BYTES], uint32_t *rowp)
{
    int vce;
    uint32_t row;
    vpn_loc(vpn, &vce, &row);
    if (rowp)
        *rowp = row;
    return read_phys(vce, row, data, m);
}

/* ---- YAFTL's map, from the BTOCs ---------------------------------------------
 * LPN -> vpn in blocks of 1024 LPNs, each allocated when its first LPN turns up. */

#define MB_SHIFT        10
#define MB_LPNS         (1u << MB_SHIFT)

static uint32_t **l2v;
static uint32_t NLPN, NMB;
static uint32_t mapped, maxlpn, nmapblocks;

/* When set, a map block not made yet is first filled by it (k48yaftl's map from iOS's
 * index, k48carry.c: one index page per block). */
static void (*map_fault)(uint32_t mb);

static uint32_t l2v_get(uint32_t lpn)
{
    const uint32_t *b = lpn < NLPN ? l2v[lpn >> MB_SHIFT] : NULL;
    if (!b && map_fault && lpn < NLPN) {
        map_fault(lpn >> MB_SHIFT);
        b = l2v[lpn >> MB_SHIFT];
    }
    return b ? b[lpn & (MB_LPNS - 1)] : NONE;
}

struct sbrec {
    uint32_t sb, usn;
};

/* What build_map read of each superblock, which k48yaftl's writer takes up instead of
 * reading the flash again; true of the flash until anything is programmed or erased.  st:
 * the status of the first of its first TB pages that is not unreadable (1 readable, 2
 * erased; 0 when all are), off that page, type and usn its metadata's; btoc: a user
 * superblock whose BTOC pages read as a BTOC; scanned: one without, whose pages before the
 * BTOC's were all read, pmax the highest usn among them that read (NONE: none). */
struct sbinfo {
    uint32_t usn, pmax;
    uint8_t st, off, type, btoc, scanned;
};
static struct sbinfo *sbinfo;

/* build_map stops after its survey (step 1): the map stays empty, sbinfo is made */
static int map_survey_only;

static int by_usn_desc(const void *a, const void *b)
{
    const struct sbrec *x = a, *y = b;
    return x->usn < y->usn ? 1 : x->usn > y->usn ? -1 : 0;
}

static int map_oom;

/* one 4 KiB slice of the map */
static uint32_t *map_chunk_alloc(void)
{
#ifdef K48NAND_KERNEL
    return kmalloc(MB_LPNS * 4, GFP_KERNEL);
#else
    void *p = mmap(NULL, MB_LPNS * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
#endif
}

static void map_free(void)
{
    if (!l2v)
        return;
    for (uint32_t i = 0; i < NMB; i++)
        if (l2v[i]) {
#ifdef K48NAND_KERNEL
            kfree(l2v[i]);
#else
            munmap(l2v[i], MB_LPNS * 4);
#endif
        }
    free(l2v);
    l2v = NULL;
    map_fault = NULL;
    mapped = maxlpn = nmapblocks = 0;
}

static void take(uint32_t lpn, uint32_t vpn)
{
    if (lpn >= NLPN || map_oom)
        return;
    uint32_t **bp = &l2v[lpn >> MB_SHIFT];
    if (!*bp) {
        uint32_t *p = map_chunk_alloc();
        if (!p) {
            fprintf(stderr, "k48nand: out of memory for the map\n");
            map_oom = 1;
            return;
        }
        memset(p, 0xff, MB_LPNS * 4);
        *bp = p;
        nmapblocks++;
    }
    uint32_t *e = &(*bp)[lpn & (MB_LPNS - 1)];
    if (*e != NONE)
        return;
    *e = vpn;
    mapped++;
    if (lpn > maxlpn)
        maxlpn = lpn;
}

/* The superblock's last NBTOC pages, each decrypted with the META key and its
 * own row, concatenated: one u32 LPN per user page.  0 when every one is a
 * readable BTOC page. */
static int read_btoc(uint32_t sb, uint8_t *toc, uint8_t *seen_type)
{
    uint8_t m[META_BYTES];
    for (unsigned i = 0; i < NBTOC; i++) {
        uint32_t row;
        int st = read_vpn(sb * PPSB + PPSB - NBTOC + i, pdata, m, &row);
        *seen_type = st == 1 ? m[9] : st == 2 ? 0xff : 0xfe;
        if (st != 1 || !(m[9] & T_BTOC) || (m[9] & T_INDEX))
            return -1;
        aesf_cbc(DK_META, row, pdata, toc + i * G.c->page, G.c->page);
    }
    return 0;
}

static int build_map(int verbose)
{
    static uint8_t toc[4 * MAX_PAGE];
    /* static: a kernel stack is 8 KiB */
    static unsigned types[256], user_types[256], other_types[256];
    uint8_t m[META_BYTES], ty;
    struct sbrec *sbs;
    unsigned nuser = 0, nfree = 0, nother = 0, nbad = 0, nopen = 0;
    uint64_t t0 = now_us();
    unsigned nuserpg = PPSB - NBTOC;

    if (NBTOC * G.c->page > sizeof(toc)) {
        fprintf(stderr, "k48nand: %u BTOC pages do not fit the buffer\n", NBTOC);
        return -1;
    }
    memset(types, 0, sizeof(types));
    memset(user_types, 0, sizeof(user_types));
    memset(other_types, 0, sizeof(other_types));
    map_free();
    map_oom = 0;
    NLPN = (uint32_t)((uint64_t)G.c->blocks * G.c->ppb * NCE);
    NMB = (NLPN + MB_LPNS - 1) >> MB_SHIFT;
    sbs = calloc(NSB, sizeof(*sbs));
    l2v = calloc(NMB, sizeof(*l2v));
    free(sbinfo);
    sbinfo = calloc(NSB, sizeof(*sbinfo));      /* without it the writer reads for itself */
    if (!sbs || !l2v) {
        fprintf(stderr, "k48nand: out of memory\n");
        free(sbs);
        map_free();
        return -1;
    }

    /* 1. classify: the first readable page of each superblock (one per bank) */
    for (uint32_t sb = 0; sb < NSB; sb++) {
        int st = -1;
        uint32_t off = 0;
        for (; off < TB && st < 1; off++)
            st = read_vpn(sb * PPSB + off, pdata, m, NULL);
        if (st < 1) {
            nbad++;
            continue;
        }
        if (sbinfo)
            sbinfo[sb] = (struct sbinfo){ le32(m + 4), NONE, (uint8_t)st, (uint8_t)(off - 1), m[9], 0, 0 };
        if (st == 2 || m[9] == 0xff) {
            nfree++;
            continue;
        }
        if (!IS_USER(m[9])) {
            nother++;
            other_types[m[9]]++;
            continue;
        }
        user_types[m[9]]++;
        sbs[nuser++] = (struct sbrec){ sb, le32(m + 4) };
    }
    if (verbose)
        fprintf(stderr, "k48nand: %u superblocks of %u pages (%u user + %u BTOC): %u user, %u free, %u other, "
                "%u unreadable (%u ms)\n", NSB, PPSB, nuserpg, NBTOC, nuser, nfree, nother, nbad,
                ms_since(t0));
    if (verbose)
        for (int t = 0; t < 256; t++) {
            if (user_types[t])
                fprintf(stderr, "  user superblocks with first-page type 0x%02x: %u\n", t, user_types[t]);
            if (other_types[t])
                fprintf(stderr, "  other superblocks with first-page type 0x%02x: %u\n", t, other_types[t]);
        }

    if (map_survey_only) {
        free(sbs);
        return 0;
    }

    /* 2. newest first; in each, its BTOC, later offsets first; first sighting wins */
    qsort(sbs, nuser, sizeof(*sbs), by_usn_desc);
    for (unsigned i = 0; i < nuser; i++) {
        uint32_t sb = sbs[i].sb;
        if (!read_btoc(sb, toc, &ty)) {
            if (sbinfo)
                sbinfo[sb].btoc = 1;
            for (int off = (int)nuserpg - 1; off >= 0; off--) {
                uint32_t lpn = le32(toc + 4 * off);
                if (lpn != NONE)
                    take(lpn, sb * PPSB + off);
            }
            continue;
        }
        types[ty]++;
        /* no BTOC: the superblock still being filled -- page by page */
        nopen++;
        uint32_t pmax = NONE;
        for (int off = (int)nuserpg - 1; off >= 0; off--) {
            int st = read_vpn(sb * PPSB + off, pdata, m, NULL);
            if (st == 1 && le32(m + 4) != NONE && (pmax == NONE || le32(m + 4) > pmax))
                pmax = le32(m + 4);
            if (st == 1 && IS_USER(m[9]))
                take(le32(m), sb * PPSB + off);
        }
        if (sbinfo)
            sbinfo[sb].scanned = 1, sbinfo[sb].pmax = pmax;
    }
    free(sbs);
    if (map_oom) {
        map_free();
        return -1;
    }
    if (verbose) {
        fprintf(stderr, "k48nand: %u LPNs mapped (highest 0x%x, %u KB of map), %u superblock(s) read page by "
                "page (%u ms)\n", mapped, maxlpn, nmapblocks * MB_LPNS * 4 / 1024, nopen, ms_since(t0));
        for (int t = 0; t < 256; t++)
            if (types[t])
                fprintf(stderr, "  %u superblock(s) whose BTOC page read as %s 0x%02x\n", types[t],
                        t == 0xfe ? "unreadable" : "type", t);
    }
    return 0;
}

/* ---- disk0: one logical page, decrypted ---------------------------------- */

static unsigned bad_reads;

/* Test hook: this LPN's page is taken as unreadable after it is read, to show
 * the failure reaching the caller (the driver's fault_lpn parameter). */
static uint32_t fault_lpn = NONE;

static int read_lpn(uint32_t lpn, uint8_t *out)
{
    uint8_t m[META_BYTES];
    uint32_t vpn = l2v_get(lpn);
    if (vpn == NONE) {                          /* never written (or trimmed): zeroes */
        memset(out, 0, G.c->page);
        return 0;
    }
    k48dma_want(DK_USER, lpn);
    int st = read_vpn(vpn, pdata, m, NULL);
    k48dma_want(NULL, 0);
    int plain = k48dma_take(pdata, DK_USER, lpn);
    if (lpn == fault_lpn)
        st = -1;
    if (st != 1 || !IS_USER(m[9]) || le32(m) != lpn) {
        if (bad_reads++ < 20)
            fprintf(stderr, "k48nand: LPN 0x%x at vpn 0x%x: status %d type 0x%02x lpn 0x%x -- EIO\n",
                    lpn, vpn, st, m[9], le32(m));
        return -1;
    }
    if (plain)                                  /* the DMA engine's AES has done it */
        memcpy(out, pdata, G.c->page);
    else
        aesf_cbc(DK_USER, lpn, pdata, out, G.c->page);
    return 0;
}

/* ---- LwVM ---------------------------------------------------------------------
 * Header at disk byte 0: type GUID (16), GUID (16), media size u64 @0x20,
 * partitions u32 @0x28, CRC32 u32 @0x2c (over 0x1000 bytes with it zeroed), 12
 * records of 0x80 at 0x200 (type, guid, begin, end, attributes, UTF-16LE name
 * at +0x38), u16 chunk map[1024] at 0x800: partition << 12 | its chunk, 0xf000
 * header, 0xf3ff free.  Chunk = 2^bitlength((media - 1) >> 10). */

#define LWVM_HDR        0xf000
#define LWVM_FREE       0xf3ff
#define NO_CHUNK        0xffff

struct part {
    char name[40];
    uint64_t begin, end, size;
    uint32_t nchunks;
    uint16_t phys[1024];
};

struct lwvm {
    int kind;                   /* 1 6A9088CF (CRC), 2 B189A519 (legacy, no CRC) */
    int crc_ok;
    uint32_t crc, crc_calc;
    uint64_t media, chunk;
    unsigned chunk_bits;        /* chunk = 1 << chunk_bits */
    int n;
    struct part parts[12];
};

static const uint8_t LWVM_MAGIC[2][16] = {
    { 0x6a, 0x90, 0x88, 0xcf, 0x8a, 0xfd, 0x63, 0x0a, 0xe3, 0x51, 0xe2, 0x48, 0x87, 0xe0, 0xb9, 0x8b },
    { 0xb1, 0x89, 0xa5, 0x19, 0x4f, 0x59, 0x4b, 0x1d, 0xad, 0x44, 0x1e, 0x12, 0x7a, 0xaf, 0x45, 0x39 },
};

static uint32_t crc32_ieee(uint32_t crc, const uint8_t *p, size_t n)
{
    crc = ~crc;
    while (n--) {
        crc ^= *p++;
        for (int k = 0; k < 8; k++)
            crc = crc >> 1 ^ (0xedb88320u & -(crc & 1));
    }
    return ~crc;
}

/* h: the first 0x1000 bytes of disk0 */
static int lwvm_parse(const uint8_t *h, struct lwvm *L)
{
    static const uint8_t zero4[4] = { 0 };
    memset(L, 0, sizeof(*L));
    L->kind = !memcmp(h, LWVM_MAGIC[0], 16) ? 1 : !memcmp(h, LWVM_MAGIC[1], 16) ? 2 : 0;
    if (!L->kind)
        return -1;
    L->media = le64(h + 0x20);
    L->n = le32(h + 0x28);
    L->crc = le32(h + 0x2c);
    L->crc_calc = crc32_ieee(crc32_ieee(crc32_ieee(0, h, 0x2c), zero4, 4), h + 0x30, 0x1000 - 0x30);
    L->crc_ok = L->crc == L->crc_calc;
    if (!L->media || L->n > 12)
        return -1;
    unsigned bits = 0;
    for (uint64_t x = (L->media - 1) >> 10; x; x >>= 1)
        bits++;
    L->chunk = 1ull << bits;
    L->chunk_bits = bits;
    const uint8_t *map = h + 0x800;
    for (int i = 0; i < L->n; i++) {
        struct part *p = &L->parts[i];
        const uint8_t *r = h + 0x200 + i * 0x80;
        p->begin = le64(r + 0x20);
        p->end = le64(r + 0x28);
        for (int c = 0; c < 36; c++)            /* UTF-16LE, ASCII in practice */
            p->name[c] = r[0x38 + 2 * c] && !r[0x39 + 2 * c] ? r[0x38 + 2 * c] : (r[0x38 + 2 * c] ? '?' : 0);
        p->name[36] = 0;
        for (int c = 0; c < 1024; c++)
            p->phys[c] = NO_CHUNK;
        for (int c = 0; c < 1024; c++) {
            uint16_t v = le16(map + 2 * c);
            if (v == LWVM_HDR || v == LWVM_FREE || v >> 12 != i)
                continue;
            p->phys[v & 0xfff] = c;
            if ((v & 0xfffu) + 1 > p->nchunks)
                p->nchunks = (v & 0xfff) + 1;
        }
        p->size = p->end > p->begin ? p->end - p->begin : 0;
        if (p->size > p->nchunks * L->chunk)
            p->size = p->nchunks * L->chunk;
    }
    return 0;
}

static struct lwvm LW;

static int lwvm_load(void)
{
    static uint8_t h[MAX_PAGE];
    for (uint32_t off = 0; off < 0x1000; off += G.c->page)
        if (read_lpn(off / G.c->page, h + off))
            return -1;
    if (lwvm_parse(h, &LW)) {
        fprintf(stderr, "k48nand: no LwVM header at disk0 byte 0:");
        for (int i = 0; i < 16; i++)
            fprintf(stderr, " %02x", h[i]);
        fprintf(stderr, "\n");
        return -1;
    }
    fprintf(stderr, "k48nand: LwVM %s header, CRC32 0x%08x %s (computed 0x%08x); its IV comes from LPN 0, "
            "the same for both LFSR constants\n", LW.kind == 1 ? "6A9088CF" : "legacy B189A519", LW.crc,
            LW.crc_ok ? "ok" : LW.kind == 1 ? "BAD" : "(none expected)", LW.crc_calc);
    return 0;
}

static struct part *part_by_name(const char *name)
{
    for (int i = 0; i < LW.n; i++)
        if (!strcmp(LW.parts[i].name, name))
            return &LW.parts[i];
    return NULL;
}

static uint32_t page_lpn(const struct part *p, uint64_t off)
{
    uint64_t c = off >> LW.chunk_bits;
    if (c >= p->nchunks || p->phys[c] == NO_CHUNK)
        return NONE;
    return (uint32_t)(((uint64_t)p->phys[c] * LW.chunk + (off & (LW.chunk - 1))) >> __builtin_ctz(G.c->page));
}

static uint32_t part_vpn(const struct part *p, uint64_t off)
{
    uint32_t lpn = page_lpn(p, off);
    return lpn == NONE ? NONE : l2v_get(lpn);
}

static int read_part_pages(struct part *p, uint64_t off, uint8_t *out, uint32_t len)
{
    static uint8_t page[MAX_PAGE] __attribute__((aligned(8)));
    uint32_t pg = G.c->page;
    unsigned pg_bits = __builtin_ctz(pg);      /* pages and chunks are powers of two: */
    while (len) {                               /* shifts, as a kernel has no 64-bit divide */
        uint64_t c = off >> LW.chunk_bits;
        if (c >= p->nchunks || p->phys[c] == NO_CHUNK)
            return -1;
        uint64_t d0 = (uint64_t)p->phys[c] * LW.chunk + (off & (LW.chunk - 1));
        uint32_t in = (uint32_t)(d0 & (pg - 1)), n = pg - in < len ? pg - in : len;
        if (seq_on()) {                         /* all looked up before any is armed: */
            uint32_t w[SEQ_WINDOW], l[SEQ_WINDOW];      /* a lookup may read the flash */
            int k = 0;
            for (uint64_t o = off - in; k < SEQ_WINDOW && o < off + len; o += pg, k++) {
                l[k] = page_lpn(p, o);
                w[k] = part_vpn(p, o);
            }
            pipe_feed(w, l, k);
        } else if (len > n) {
            uint32_t next = part_vpn(p, off + n);
            read_ahead_vpn(part_vpn(p, off), next);
            want_ahead_vpn(next, page_lpn(p, off + n));
        }
        int whole = n == pg && !((uintptr_t)out & 7);   /* decrypted in place */
        if (read_lpn((uint32_t)(d0 >> pg_bits), whole ? out : page))
            return -1;
        if (!whole)
            memcpy(out, page + in, n);
        out += n;
        off += n;
        len -= n;
    }
    return 0;
}

static void read_part_end(void)
{
    for (int b = 0; b < NBUS; b++) {
        drop_ahead(b);
        pipe_flush(b);
    }
}

/* The pages the pipeline read since the last call, read again by the
 * single-page path: 0 when each is the same page with the same ECC verdict.
 * A difference turns the pipeline off for good. */
static int seq_verify(void)
{
    static uint8_t page[MAX_PAGE] __attribute__((aligned(8)));
    int bad = 0, mode = dma_mode;
    seq_hold = 1;
    dma_mode = 0;
    for (unsigned i = 0; i < seq_nrec && !bad; i++) {
        const struct seqrec *r = &seqrec[i];
        struct eccres e;
        uint8_t meta[META_BYTES], nst;
        int fail = read_page(r->bus, r->ce, r->row, page, meta, 0, G.sectors, &e, &nst);
        if (!fail && r->plain)
            aesf_cbc(DK_USER, r->lpn, page, page, G.c->page);
        if (fail || e.status != r->status || seq_hash(page, meta) != r->hash) {
            fprintf(stderr, "k48nand: FMI%d CE%d row 0x%06x: the pipeline and the single-page path disagree\n",
                    r->bus, r->ce, r->row);
            bad = 1;
            if (r->dma) {
                dma_give_up("a pipelined page differs from its PIO read");
                mode = 0;
            }
        }
    }
    dma_mode = mode;
    if (bad)
        seq_off("its pages are not those of the single-page path");
    else if ((seq_proved += seq_nrec) >= SEQ_PROVE)
        fprintf(stderr, "k48nand: read pipeline: %u pages read again by the single-page path, all the same\n",
                seq_proved);
    seq_nrec = 0;
    seq_hold = 0;
    return bad;
}

/* The first SEQ_PROVE pages the pipeline reads are read again before their
 * request returns; if any differs the request is read again without it. */
static int read_part(struct part *p, uint64_t off, uint8_t *out, uint32_t len)
{
    int r = read_part_pages(p, off, out, len);
    read_part_end();
    if (seq_nrec && seq_verify()) {
        r = read_part_pages(p, off, out, len);
        read_part_end();
    }
    return r;
}

/* ---- commands: FTL ------------------------------------------------------------ */

static int ftl_open(const char *what)
{
    int verbose_vfl = !strcmp(what, "vfl");
    trace = trace > 1 ? 1 : 0;
    if (aesf_check() || load_state() || vsvfl_setup())
        return -1;
    for (int b = 0; b < NBUS; b++)
        if ((cemap >> (b * 8)) & 0xff && !claim(b))
            return -1;
    if (vfl_open(verbose_vfl))
        return -1;
    fprintf(stderr, "k48nand: %u CEs x %u banks, %u usable superblocks of %u pages (%u MB), BTOC %u page(s)\n",
            NCE, BPC, NSB, PPSB, PPSB * (G.c->page >> 10) >> 10, NBTOC);
    return 0;
}

#ifndef K48NAND_KERNEL
static int cmd_ftl(const char *c, int argc, char **argv)
{
    if (ftl_open(c))
        return 1;
    if (!strcmp(c, "vfl"))
        return 0;
    if (build_map(1))
        return 1;
    if (!strcmp(c, "map")) {
        printf("map: %u LPNs mapped, highest 0x%x (disk0 up to %llu MB written)\n", mapped, maxlpn,
               (unsigned long long)(maxlpn + 1ull) * G.c->page >> 20);
        for (uint32_t l = 0; l < 4; l++)
            printf("  LPN %u -> vpn 0x%x\n", l, l2v_get(l));
        return 0;
    }
    if (!strcmp(c, "lpn")) {
        static uint8_t b[MAX_PAGE];
        const char *out = NULL;
        uint32_t lpn = 0, n = 1;
        int pos = 0;
        for (int i = 0; i < argc; i++)
            if (!strcmp(argv[i], "-o") && i + 1 < argc)
                out = argv[++i];
            else if (pos++ == 0)
                lpn = strtoul(argv[i], NULL, 0);
            else
                n = strtoul(argv[i], NULL, 0);
        if (!pos)
            die("lpn LPN [N] [-o FILE]");
        FILE *f = out ? fopen(out, "wb") : NULL;
        if (out && !f) {
            perror(out);
            return 1;
        }
        for (uint32_t i = 0; i < n; i++) {
            if (read_lpn(lpn + i, b))
                return 1;
            if (f) {
                if (fwrite(b, 1, G.c->page, f) != G.c->page) {
                    perror(out);
                    return 1;
                }
            } else {
                printf("LPN 0x%x (vpn 0x%x), USER key, IV from the LPN (LFSR 0x%08x), first 512 bytes:\n", lpn + i,
                       l2v_get(lpn + i), iv_poly);
                hexdump(b, 512, 0);
            }
        }
        if (f && fclose(f)) {
            perror(out);
            return 1;
        }
        if (f)
            printf("wrote %s (%u bytes)\n", out, n * G.c->page);
        return 0;
    }
    if (lwvm_load())
        return 1;
    if (!strcmp(c, "parts")) {
        printf("LwVM: %d partition(s), media %llu MB, chunks of %llu MB\n", LW.n,
               (unsigned long long)(LW.media >> 20), (unsigned long long)(LW.chunk >> 20));
        for (int i = 0; i < LW.n; i++) {
            printf("%-10s %6llu MB  begin 0x%llx end 0x%llx  %u chunks, first at disk chunk %d\n", LW.parts[i].name,
                   (unsigned long long)(LW.parts[i].size >> 20), (unsigned long long)LW.parts[i].begin,
                   (unsigned long long)LW.parts[i].end, LW.parts[i].nchunks,
                   LW.parts[i].phys[0] == NO_CHUNK ? -1 : LW.parts[i].phys[0]);
        }
        return 0;
    }
    if (!strcmp(c, "yaftl")) {
        /* read-only: YAFTL's control superblocks (VSVFL context +0x69a lists
         * them), the newest context set ("CX01" header: +0x10 its weaveSeq W,
         * +0x2c its page count n), the slot layout (a set every n + 1 pages,
         * the page after a set erased while it is trusted), and what follows
         * the newest set: nothing (iOS quick-mounts it) or the marker, one page
         * with W + 1 (iOS restores).  Project Cascadia's k93yaftl ctl_find,
         * without its 10-page assumption. */
        static uint8_t dec[MAX_PAGE];
        uint8_t m[META_BYTES];
        uint32_t row, best_sb = NONE, best_off = 0, best_n = 0, best_W = 0, best_next = 0;
        for (unsigned ci = 0; ci < NCE; ci++)
            for (int i = 0; i < 3; i++) {
                uint32_t sb = V[ci].ctrl[i], seen = 0, next = PPSB, nctx = 0, nsets = 0;
                for (unsigned c2 = 0; c2 < ci * 3 + i; c2++)
                    seen |= V[c2 / 3].ctrl[c2 % 3] == sb;
                if (sb >= NSB || seen)
                    continue;
                for (uint32_t off = 0; off < PPSB; off++) {
                    int st = read_vpn(sb * PPSB + off, pdata, m, &row);
                    if (st == 2) {
                        next = off;
                        break;
                    }
                    if (argc > 0 && !strcmp(argv[0], "-v"))
                        printf("    sb %u page %4u: status %d type 0x%02x usn 0x%08x lpn 0x%08x b8 0x%02x\n", sb, off,
                               st, m[9], le32(m + 4), le32(m), m[8]);
                    if (st != 1 || m[9] != 0x20)
                        continue;
                    nctx++;
                    aesf_cbc(DK_META, row, pdata, dec, 64);
                    if (memcmp(dec, "CX01", 4))
                        continue;
                    uint32_t W = le32(dec + 0x10), n = le32(dec + 0x2c);
                    nsets++;
                    printf("  control superblock %u page %4u: CX01 set, %u pages, W 0x%08x, page usn 0x%08x\n", sb,
                           off, n, W, le32(m + 4));
                    if (le32(m + 4) == W && (best_sb == NONE || W > best_W)) {
                        best_sb = sb;
                        best_off = off;
                        best_n = n;
                        best_W = W;
                    }
                }
                if (best_sb == sb)
                    best_next = next;
                printf("control superblock %u (vCE %u list): %u pages written, %u context pages, %u sets\n", sb, ci,
                       next, nctx, nsets);
            }
        if (best_sb == NONE) {
            printf("no CX01 context set in any control superblock\n");
            return 1;
        }
        printf("newest set: superblock %u page %u, %u pages, W 0x%08x; slots of %u pages %s\n", best_sb, best_off,
               best_n, best_W, best_n + 1, best_off % (best_n + 1) ? "DO NOT line up with it" : "line up with it");
        for (uint32_t k = 0; k < best_n; k++) {
            int st = read_vpn(best_sb * PPSB + best_off + k, pdata, m, NULL);
            if (st != 1 || m[9] != 0x20 || le32(m + 4) != best_W)
                printf("  set page %u: status %d type 0x%02x usn 0x%08x -- NOT WHOLE\n", best_off + k, st, m[9],
                       le32(m + 4));
        }
        for (uint32_t s = 0; best_n && s < best_off; s += best_n + 1) {
            int st = read_vpn(best_sb * PPSB + s + best_n, pdata, m, NULL);
            if (st == 2)
                printf("  older slot at page %u: marker page ERASED\n", s);
        }
        uint32_t after = best_off + best_n;
        if (after < best_next) {
            int st = read_vpn(best_sb * PPSB + after, pdata, m, NULL);
            printf("after the newest set (page %u): status %d type 0x%02x usn 0x%08x: %s\n", after, st, m[9],
                   le32(m + 4), st == 1 && m[9] == 0x20 && le32(m + 4) == best_W + 1
                                    ? "iOS's marker (W + 1): the next iOS mount restores"
                                    : "NOT the marker");
        } else {
            printf("after the newest set: erased (page %u is the next free): iOS would quick-mount this set\n",
                   best_next);
        }
        for (unsigned ci = 0; ci < NCE; ci++) {
            uint32_t sel = NONE, bu = 0;
            for (int i = 0; i < 3; i++) {
                uint32_t sb = V[ci].ctrl[i];
                if (sb < NSB && read_vpn(sb * PPSB, pdata, m, NULL) == 1 && le32(m + 4) != NONE &&
                    (sel == NONE || le32(m + 4) > bu))
                    sel = sb, bu = le32(m + 4);
            }
            printf("vCE %u's list %u %u %u selects superblock %u%s\n", ci, V[ci].ctrl[0], V[ci].ctrl[1],
                   V[ci].ctrl[2], sel, sel == best_sb ? "" : " (NOT the one with the newest set)");
        }
        return 0;
    }
    if (!strcmp(c, "where")) {
        /* every copy of the LPN behind a partition offset: which superblock
         * (its first page's usn), which page, the page's own spare usn and
         * type, and a hash of the decrypted contents -- to compare the copy
         * the map chose with the others */
        static uint8_t toc[4 * MAX_PAGE], dec[MAX_PAGE];
        uint8_t m[META_BYTES], ty;
        if (argc < 2)
            die("where NAME OFFSET");
        struct part *p = part_by_name(argv[0]);
        uint64_t off = strtoull(argv[1], NULL, 0);
        if (!p || off / LW.chunk >= p->nchunks || p->phys[off / LW.chunk] == NO_CHUNK)
            die("where: no such partition or offset");
        uint64_t d0 = p->phys[off / LW.chunk] * LW.chunk + off % LW.chunk;
        uint32_t lpn = (uint32_t)(d0 / G.c->page), chosen = l2v_get(lpn), ncopies = 0;
        printf("%s+0x%llx -> disk 0x%llx -> LPN 0x%x; the map chose vpn 0x%x\n", p->name, (unsigned long long)off,
               (unsigned long long)d0, lpn, chosen);
        for (uint32_t sb = 0; sb < NSB; sb++) {
            int st = -1;
            for (uint32_t o = 0; o < TB && st < 1; o++)
                st = read_vpn(sb * PPSB + o, pdata, m, NULL);
            if (st != 1 || !IS_USER(m[9]))
                continue;
            uint32_t sbusn = le32(m + 4);
            int have_btoc = !read_btoc(sb, toc, &ty);
            for (uint32_t o = 0; o < PPSB - NBTOC; o++) {
                if (have_btoc && le32(toc + 4 * o) != lpn)
                    continue;
                uint32_t row;
                st = read_vpn(sb * PPSB + o, pdata, m, &row);
                if (!have_btoc && (st != 1 || !IS_USER(m[9]) || le32(m) != lpn))
                    continue;
                uint64_t h = 0;
                if (st == 1) {
                    aesf_cbc(DK_USER, lpn, pdata, dec, G.c->page);
                    h = fnv1a64(0xcbf29ce484222325ull, dec, G.c->page);
                }
                printf("  vpn 0x%08x: superblock %4u (usn 0x%08x, %s) page %4u: status %d type 0x%02x spare lpn 0x%x "
                       "usn 0x%08x hash %016llx%s\n", sb * PPSB + o, sb, sbusn, have_btoc ? "BTOC" : "open", o, st,
                       m[9], le32(m), le32(m + 4), (unsigned long long)h, sb * PPSB + o == chosen ? "  <- map" : "");
                ncopies++;
            }
        }
        printf("%u cop%s found\n", ncopies, ncopies == 1 ? "y" : "ies");
        return 0;
    }
    if (!strcmp(c, "pdump")) {
        static uint8_t buf[1 << 20];
        if (argc < 2)
            die("pdump NAME FILE [MB]");
        struct part *p = part_by_name(argv[0]);
        if (!p) {
            fprintf(stderr, "k48nand: no LwVM partition %s\n", argv[0]);
            return 1;
        }
        uint64_t size = p->size;
        if (argc > 2 && ((uint64_t)strtoul(argv[2], NULL, 0) << 20) < size)
            size = (uint64_t)strtoul(argv[2], NULL, 0) << 20;
        /* "-": standard output, to stream a partition off the iPad (its RAM
         * cannot hold one; a minimal /dev may have no /dev/stdout) */
        FILE *f = strcmp(argv[1], "-") ? fopen(argv[1], "wb") : stdout;
        if (!f) {
            perror(argv[1]);
            return 1;
        }
        uint64_t t0 = now_us();
        for (uint64_t off = 0; off < size; off += sizeof(buf)) {
            uint32_t n = size - off < sizeof(buf) ? (uint32_t)(size - off) : sizeof(buf);
            if (read_part(p, off, buf, n) || fwrite(buf, 1, n, f) != n) {
                fprintf(stderr, "k48nand: %s: failed at byte 0x%llx\n", argv[0], (unsigned long long)off);
                fclose(f);
                return 1;
            }
            if (!(off & ((64 << 20) - 1)))
                fprintf(stderr, "k48nand: %llu / %llu MB\n", (unsigned long long)(off >> 20),
                        (unsigned long long)(size >> 20));
        }
        if (fclose(f)) {
            perror(argv[1]);
            return 1;
        }
        double secs = (now_us() - t0) / 1e6;
        fprintf(stderr, "wrote %s: %llu MB of %s in %.1f s, %.2f MiB/s; read pipeline %s, %u pages, %u failure(s)\n",
                argv[1], (unsigned long long)(size >> 20), argv[0], secs, size / 1048576.0 / secs,
                seq_mode > 0 ? "on" : "off", seq_pages, seq_fails);
        return 0;
    }
    return 1;
}

/* ---- selftest (no hardware) ------------------------------------------------------- */

static int cmd_selftest(void)
{
    static const uint8_t K[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    static const uint8_t C[16] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                   0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a };
    static const uint8_t IVA[16] = { 0x61, 0, 0, 0x80, 0x51, 0, 0, 0xc0, 0x49, 0, 0, 0xe0, 0x45, 0, 0, 0xf0 };
    static const uint8_t IVB[16] = { 0x01, 0, 0, 0x80, 0x01, 0, 0, 0xc0, 0x01, 0, 0, 0xe0, 0x01, 0, 0, 0xf0 };
    static const uint8_t MICRON[4] = { 0x2c, 0x68, 0x04, 0x46 };
    uint8_t rk[176], b[16], iv[16], iv2[16];
    struct geom g;
    int bad = 0, ng, per;

    printf("whitening table T[0..3] %08x %08x %08x %08x, T[255] %08x (expect ac1f1d93 5d7600d0 27056531 "
           "b5e15d06, fb86536a)\n", WT[0], WT[1], WT[2], WT[3], WT[255]);
    bad |= WT[0] != 0xac1f1d93 || WT[1] != 0x5d7600d0 || WT[255] != 0xfb86536a;
    iv_for_poly(1, POLY_A, iv);
    iv_for_poly(1, POLY_B, iv2);
    printf("IV(1), 0x80000061:");
    for (int i = 0; i < 16; i++)
        printf(" %02x", iv[i]);
    printf("\nIV(1), 0x80000001:");
    for (int i = 0; i < 16; i++)
        printf(" %02x", iv2[i]);
    printf("\n");
    bad |= memcmp(iv, IVA, 16) || memcmp(iv2, IVB, 16);
    iv_for_poly(0x100, POLY_A, iv);
    iv_for_poly(0x100, POLY_B, iv2);
    bad |= memcmp(iv, iv2, 16) || iv_depends(0x100) || !iv_depends(0x108);
    aes_expand(K, rk);
    memcpy(b, C, 16);
    aes_decrypt_block(rk, b);
    printf("AES-128 FIPS-197 C.1 decrypt:");
    for (int i = 0; i < 16; i++)
        printf(" %02x", b[i]);
    printf("  (expect 00 11 22 .. ff)\n");
    for (int i = 0; i < 16; i++)
        bad |= b[i] != (uint8_t)(i * 0x11);
    aes_encrypt_block(rk, b);
    printf("AES-128 FIPS-197 C.1 encrypt:");
    for (int i = 0; i < 16; i++)
        printf(" %02x", b[i]);
    printf("  (expect 69 c4 e0 d8 .. c5 5a)\n");
    bad |= memcmp(b, C, 16) != 0;
    {
        /* CBC: encryption undoes decryption, with an IV whose seed depends
         * on the LFSR constant */
        uint8_t p[64], c2[64], back[64];
        for (int i = 0; i < 64; i++)
            p[i] = (uint8_t)(i * 7 + 3);
        aes_cbc_encrypt_p(KEY_USER, 0x1235, POLY_A, p, c2, 64);
        aes_cbc_decrypt_p(KEY_USER, 0x1235, POLY_A, c2, back, 64);
        printf("AES-128-CBC encrypt then decrypt (USER key, seed 0x1235): %s\n",
               memcmp(back, p, 64) ? "MISMATCH" : "identical");
        bad |= memcmp(back, p, 64) != 0;
        uint8_t m0[META_BYTES] = { 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x10 }, mw[META_BYTES], mu[META_BYTES];
        meta_whiten(m0, mw, 0xfa007);
        meta_unwhiten(mw, mu, 0xfa007);
        printf("metadata whitening then unwhitening: %s\n", memcmp(m0, mu, META_BYTES) ? "MISMATCH" : "identical");
        bad |= memcmp(m0, mu, META_BYTES) != 0;
    }
    bad |= aesf_check() != 0;
    int saved = ecc_thr;
    ecc_thr = 15;
    bad |= geom_for(MICRON, &g) || g.sectors != 4 || g.ecc_bits != 30 || g.parity != 53 || g.cfg != 0xf5 ||
           g.datsiz != 0x14540004 || g.ecc_cfg != 0x20f00 || ecc_cfg_a4(g.ecc_bits + 1) != 0x21f00 ||
           g.c->spare != 224 || g.c->page != 4096 || g.c->ppb != 256 || g.c->blocks != 4096;
    ecc_thr = saved;
    const struct board *bd = board_for(MICRON, 0x505, &ng, &per);
    bad |= !bd || bd->vendor != 0x120014 || ng != 2 || per != 2 || bd->t[0] != 0x19 || bd->t[7] != 0x0f;
    bad |= btoc_pages(256 * 8, 4096) != 2 || btoc_pages(256 * 8, 8192) != 1;
    printf("Micron 2c 68 04 46: FMI_CFG 0x%02x DATSIZ 0x%08x ECC_CFG 0x%08x (t+1: 0x%08x), board 0x%06x, "
           "BTOC %u page(s)\n", g.cfg, g.datsiz, g.ecc_cfg, ecc_cfg_a4(g.ecc_bits + 1), bd ? bd->vendor : 0,
           btoc_pages(256 * 8, 4096));
    printf("%s\n", bad ? "SELFTEST FAILED" : "selftest ok");
    return bad;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: k48nand [-q|-v|-W|-I POLY|-T N|t1] COMMAND ...\n"
            "  selftest | geom [ID [CEMAP]] | regs | init | flash | id | sig [-a]\n"
            "  read BUS CE PAGE [-s] [-k auto|none|meta|user:LPN] [-o FILE] [-O FILE]\n"
            "  raw BUS CE PAGE [FILE] | scan BUS CE FIRSTBLOCK NBLOCKS [-1|-s|-h] [-v]\n"
            "  backup BUS CE FIRSTBLOCK NBLOCKS   every page of the range to standard output\n"
            "  vfl | map | parts | lpn LPN [N] [-o FILE] | pdump NAME FILE [MB]\n"
            "  PAGE = row address or BLOCK:PAGE; POLY 0x80000061 (default) or 0x80000001\n");
}

/* K48NAND_LIB: included by the write tool, k48nandw.c, which has its own main */
#if !defined(K48NAND_HOST) && !defined(K48NAND_LIB)
int main(int argc, char **argv)
#else
int k48nand_main(int argc, char **argv)
#endif
{
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; i++)
        if (!strcmp(argv[i], "-q"))
            trace = 0;
        else if (!strcmp(argv[i], "-v"))
            trace = 2;
        else if (!strcmp(argv[i], "-W"))
            unwhiten = 0;
        else if (!strcmp(argv[i], "-I") && i + 1 < argc) {
            iv_poly = strtoul(argv[++i], NULL, 0);
            iv_poly_forced = 1;
            if (iv_poly != POLY_A && iv_poly != POLY_B) {
                usage();
                return 1;
            }
        } else if (!strcmp(argv[i], "-T") && i + 1 < argc) {
            i++;
            ecc_thr = !strcmp(argv[i], "t1") ? -1 : (int)strtol(argv[i], NULL, 0);
            if (ecc_thr > 31) {
                usage();
                return 1;
            }
        } else {
            usage();
            return 1;
        }
    if (i >= argc) {
        usage();
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    whiten_init();
    aes_init();
    aesf_init();
    const char *c = argv[i];
    argc -= i + 1;
    argv += i + 1;
    if (!strcmp(c, "selftest"))
        return cmd_selftest();
    if (!strcmp(c, "geom"))
        return cmd_geom(argc, argv);
    static const char *const CMDS[] = { "regs", "init", "flash", "id", "read", "raw", "scan", "sig",
                                        "vfl", "map", "parts", "lpn", "pdump", "where", "backup", "yaftl" };
    int known = 0;
    for (size_t k = 0; k < sizeof(CMDS) / sizeof(CMDS[0]); k++)
        known |= !strcmp(c, CMDS[k]);
    if (!known) {
        usage();
        return 1;
    }
    open_hw();
    if (!strcmp(c, "regs"))
        return cmd_regs();
    if (!strcmp(c, "init"))
        return cmd_init();
    if (!strcmp(c, "flash"))
        return cmd_flash();
    if (!strcmp(c, "id"))
        return cmd_id();
    if (!strcmp(c, "read"))
        return cmd_read(argc, argv);
    if (!strcmp(c, "raw"))
        return cmd_raw(argc, argv);
    if (!strcmp(c, "backup"))
        return cmd_backup(argc, argv);
    if (!strcmp(c, "scan"))
        return cmd_scan(argc, argv);
    if (!strcmp(c, "sig"))
        return cmd_sig(argc, argv);
    return cmd_ftl(c, argc, argv);
}
#endif /* !K48NAND_KERNEL: the command-line tool */
