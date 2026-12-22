/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * k48ap-hold: RAM with known physical addresses on the iPad 1's iOS 5, and a
 * loader that starts Linux from iOS through it.
 *
 * Pages of this process are wired and tagged; scanning the kernel's linear
 * map (physical 0x40000000 at 0x80000000) through the kernel task
 * (task_for_pid 0) finds their physical addresses, confirmed by changing a
 * page here and reading it back through the kernel. Nothing else in iOS
 * uses these pages while this process runs.
 *
 *   k48ap-hold [POOL_MIB]   (default 48) holds a 64 KiB-aligned 64 KiB
 *                           block, prints "phys 0x........" (for kloader)
 *   k48ap-hold boot STUB IBEC PAYLOAD [IBSS]
 *                           stages the boot images, hooks the wake path and
 *                           puts iOS to sleep: Linux starts on wake (IBEC
 *                           "-": straight from the stub, display left off;
 *                           IBSS: wake -> iBSS -> iBEC -> Linux)
 *   k48ap-hold sleep        schedules wakes and puts the system to sleep
 *   k48ap-hold peek PHYS    prints 16 bytes of RAM at physical PHYS
 *   k48ap-hold mmio PHYS [OFF[=VAL]...]  reads (or writes) registers through
 *                           the kernel's mapping
 *   k48ap-hold regions [VA] lists the kernel map and what reads it allows
 *
 * boot: on wake, larm_init_tramp jumps to ios/hold/stub.S in a 64 KiB block of
 * this process. The stub copies the payload's pages to 0x40000000 and
 * iBEC's to 0x41000000 and starts iBEC; iBEC sets up the display and its
 * auto-boot jumps to the payload (ios/bootchain/derive.py).
 */
typedef unsigned int u32;
typedef unsigned char u8;
typedef u32 mach_port_t;
typedef int kern_return_t;

extern mach_port_t mach_task_self_;
kern_return_t task_for_pid(mach_port_t, int, mach_port_t *);
kern_return_t vm_allocate(mach_port_t, u32 *, u32, int);
kern_return_t vm_deallocate(mach_port_t, u32, u32);
kern_return_t vm_read_overwrite(mach_port_t, u32, u32, u32, u32 *);
kern_return_t vm_read(mach_port_t, u32, u32, u32 *, u32 *);
kern_return_t vm_write(mach_port_t, u32, u32, u32);
kern_return_t vm_region_recurse_64(mach_port_t, u32 *, u32 *, u32 *, u32 *, u32 *);
int sysctlbyname(const char *, void *, unsigned long *, void *, unsigned long);
int mlock(const void *, unsigned long);
int munlock(const void *, unsigned long);
int open(const char *, int, ...);
long read(int, void *, unsigned long);
long long lseek(int, long long, int);
int close(int);
int printf(const char *, ...);
int fflush(void *);
int atoi(const char *);
unsigned long strtoul(const char *, char **, int);
void *CFStringCreateWithCString(void *, const char *, u32);
void *CFDateCreate(void *, double);
double CFAbsoluteTimeGetCurrent(void);
int IOPMSchedulePowerEvent(void *, void *, void *);
mach_port_t IOPMFindPowerManagement(mach_port_t);
int IOPMSleepSystem(mach_port_t);
void *CFNumberCreate(void *, long, const void *);
kern_return_t IORegistryEntrySetCFProperty(mach_port_t, const void *, const void *);
void *IOServiceMatching(const char *);
mach_port_t IOServiceGetMatchingService(mach_port_t, void *);
kern_return_t IOServiceOpen(mach_port_t, mach_port_t, u32, mach_port_t *);
kern_return_t IOServiceClose(mach_port_t);
kern_return_t IOObjectRelease(mach_port_t);
kern_return_t IOConnectCallStructMethod(mach_port_t, u32, const void *, unsigned long, void *, unsigned long *);
void sync(void);
int kill(int, int);
u32 arc4random(void);
unsigned int sleep(unsigned int);
void (*signal(int, void (*)(int)))(int);
void exit(int);

#define PAGE		4096u
#define RUN		(64u * 1024)
#define RUN_PAGES	(RUN / PAGE)
#define PHYS_BASE	0x40000000u
#define VIRT_BASE	0x80000000u
#define MAGIC		0x4b343861u		/* "a84K" */
#define MAP_MAGIC	0x4b34386du		/* ios/bootchain/ibec-autoboot.S */
#define MAX_PAGES	(128u * 256)		/* 128 MiB */
#define SIGHUP		1
#define SIG_IGN		((void (*)(int))1)
#define PAYLOAD_DST	0x40000000u		/* where boot/trampoline.S runs */
#define PAYLOAD_STAGE	0x40000000u		/* with iBEC: in place; its RAM clear is */
#define PAYLOAD_STAGE_MAX 0x800000u		/* patched out (ios/bootchain/derive.py) */
#define IBEC_DST	0x41000000u		/* iBEC moves itself on from here */
#define IBSS_DST	0x42000000u		/* iBSS too, to SRAM */
#define STUB_TABLE	256u			/* offset of the stub's page table */
#define KERNEL_TEXT	0x80001000u		/* searched for larm_init_tramp */
#define KERNEL_TEXT_LEN	0x00d00000u

static mach_port_t kernel;
static u32 memsize, pool, npages;
static u32 phys[MAX_PAGES];
static u8 keep[MAX_PAGES];
static unsigned short owner[0x10000000 / PAGE];	/* all 256 MiB: pool index + 1 */

static void fail(const char *what, int kr)
{
	printf("error: %s (%d)\n", what, kr);
	fflush(0);
	exit(1);
}

static void copy(void *dst, const void *src, u32 n)
{
	u8 *d = dst;
	const u8 *s = src;
	while (n--)
		*d++ = *s++;
}

static int same(const void *a, const void *b, u32 n)
{
	const u8 *x = a, *y = b;
	while (n--)
		if (*x++ != *y++)
			return 0;
	return 1;
}

/* One word of RAM at a physical address, through the linear map. */
static u32 rd(u32 pa)
{
	u32 w = 0, got = 0;
	vm_read_overwrite(kernel, pa - PHYS_BASE + VIRT_BASE, 4, (u32)&w, &got);
	return w;
}

/* Kernel memory into BUF. The kernel copies small reads through a buffer,
 * which works on the linear map and kernel text; page-sized reads need a VM
 * map entry, which the linear map does not have. */
static int kread(u32 va, void *buf, u32 len)
{
	for (u32 o = 0; o < len; o += 2048) {
		u32 n = len - o < 2048 ? len - o : 2048, got = 0;
		if (vm_read_overwrite(kernel, va + o, n, (u32)buf + o, &got) || got != n)
			return -1;
	}
	return 0;
}

static void setup(void)
{
	unsigned long len = sizeof(memsize);
	kern_return_t kr;
	if (sysctlbyname("hw.memsize", &memsize, &len, 0, 0) || !memsize)
		fail("hw.memsize", -1);
	kr = task_for_pid(mach_task_self_, 0, &kernel);
	if (kr || !kernel)
		fail("task_for_pid 0", kr);
}

/* Wire a pool of MIB MiB and find the physical address of each page. */
static void map_pool(u32 mib)
{
	u32 nonce = arc4random(), found = 0, confirmed = 0;
	kern_return_t kr;
	if (mib < 1 || mib > MAX_PAGES / 256)
		fail("pool size in MiB out of range", (int)mib);
	npages = mib * 256;
	kr = vm_allocate(mach_task_self_, &pool, npages * PAGE, 1);
	if (kr)
		fail("vm_allocate pool", kr);
	for (u32 i = 0; i < npages; i++) {
		volatile u32 *p = (u32 *)(pool + i * PAGE);
		p[0] = MAGIC;
		p[1] = nonce;
		p[2] = i;
		p[3] = ~(nonce ^ i);
	}
	if (mlock((void *)pool, npages * PAGE))
		fail("mlock", -1);
	/* The tags are in the first 16 bytes of each page. They may also turn
	 * up in copies; the check below keeps only the pages that follow this
	 * process's writes. */
	for (u32 off = 0; off < memsize; off += PAGE) {
		u32 p[4], got = 0;
		if (vm_read_overwrite(kernel, VIRT_BASE + off, sizeof(p), (u32)p, &got) ||
		    got != sizeof(p))
			continue;
		if (p[0] == MAGIC && p[1] == nonce && p[2] < npages &&
		    p[3] == ~(nonce ^ p[2]) && !phys[p[2]])
			phys[p[2]] = PHYS_BASE + off;
	}
	for (u32 i = 0; i < npages; i++) {
		u32 check = arc4random() | 1;
		if (!phys[i])
			continue;
		found++;
		((volatile u32 *)(pool + i * PAGE))[4] = check;
		if (rd(phys[i] + 16) != check) {
			phys[i] = 0;
			continue;
		}
		confirmed++;
		owner[(phys[i] - PHYS_BASE) / PAGE] = (unsigned short)(i + 1);
	}
	printf("pool %u pages, %u found, %u confirmed\n", npages, found, confirmed);
}

/* The whole pool given back, for a larger one. */
static void unmap_pool(void)
{
	munlock((void *)pool, npages * PAGE);
	vm_deallocate(mach_task_self_, pool, npages * PAGE);
	for (u32 i = 0; i < npages; i++)
		if (phys[i])
			owner[(phys[i] - PHYS_BASE) / PAGE] = 0;
	for (u32 i = 0; i < MAX_PAGES; i++)
		phys[i] = 0;
	npages = 0;
}

static int overlaps(u32 a, u32 alen, u32 b, u32 blen)
{
	return a < b + blen && b < a + alen;
}

/* A fully owned, 64 KiB-aligned 64 KiB block outside [X, X + XLEN) and
 * [Y, Y + YLEN), or ~0. */
static u32 find_block(u32 x, u32 xlen, u32 y, u32 ylen)
{
	for (u32 b = 0; b + RUN <= memsize; b += RUN) {
		u32 k;
		if (overlaps(PHYS_BASE + b, RUN, x, xlen) || overlaps(PHYS_BASE + b, RUN, y, ylen))
			continue;
		for (k = 0; k < RUN_PAGES; k++)
			if (!owner[b / PAGE + k])
				break;
		if (k == RUN_PAGES)
			return PHYS_BASE + b;
	}
	return ~0u;
}

/* The pool page (by this process's address) at physical PA. */
static u32 va_of(u32 pa)
{
	return pool + (owner[(pa - PHYS_BASE) / PAGE] - 1u) * PAGE + pa % PAGE;
}

/* LEN bytes at offset OFF of the block at physical BLOCK, page by page:
 * its pages are contiguous physically, not in this process. */
static void block_write(u32 block, u32 off, const void *src, u32 len)
{
	const u8 *s = src;
	while (len) {
		u32 n = PAGE - (off % PAGE);
		if (n > len)
			n = len;
		copy((void *)va_of(block + off), s, n);
		off += n;
		s += n;
		len -= n;
	}
}

static void release_unkept(void)
{
	for (u32 i = 0; i < npages; i++)
		if (!keep[i])
			vm_deallocate(mach_task_self_, pool + i * PAGE, PAGE);
}

static int load(const char *path, u32 *buf, u32 *len)
{
	int fd = open(path, 0);
	long long size;
	if (fd < 0)
		return -1;
	size = lseek(fd, 0, 2);
	if (size <= 0 || size > 64 * 1024 * 1024 || lseek(fd, 0, 0) != 0 ||
	    vm_allocate(mach_task_self_, buf, (u32)size, 1)) {
		close(fd);
		return -1;
	}
	for (u32 o = 0; o < (u32)size;) {
		long n = read(fd, (void *)(*buf + o), (u32)size - o);
		if (n <= 0) {
			close(fd);
			return -1;
		}
		o += (u32)n;
	}
	close(fd);
	*len = (u32)size;
	return 0;
}

/* larm_init_tramp, where the CPU starts on wake, found as kloader finds it. */
static u32 find_tramp(u32 *orig)
{
	static const u8 p1[] = {0x0e, 0xe0, 0x9f, 0xe7, 0xff, 0xff, 0xff, 0xea,
				0xc0, 0x00, 0x0c, 0xf1};
	static const u8 p2[] = {0x9f, 0xe5, 0xff, 0xff, 0xff, 0xea, 0xc0, 0x00, 0x0c, 0xf1};
	static u8 buf[2048 + 16];
	for (u32 o = 0; o < KERNEL_TEXT_LEN; o += 2048) {
		if (kread(KERNEL_TEXT + o, buf, sizeof(buf)))
			return 0;
		for (u32 i = 0; i < 2048; i++) {
			u32 at = 0;
			if (same(buf + i, p1, sizeof(p1)))
				at = KERNEL_TEXT + o + i;
			else if (i >= 2 && same(buf + i, p2, sizeof(p2)))
				at = KERNEL_TEXT + o + i - 2;
			if (at) {
				copy(orig, buf + (at - KERNEL_TEXT - o), 8);
				return at;
			}
		}
	}
	return 0;
}

/* iOS's FTL writes a quick-mount context set now: AppleNANDFTLUserClient's
 * WMR_CtrlIO selector 0x10000200 (YAFTL_GetStruct) flushes the index caches,
 * sets their count to the size passed (10, iOS's own) and writes a full set, as
 * at shutdown.  The set stays current until iOS's next NAND write, so Linux
 * starts on it when this is the last thing before the sleep.  0: written. */
static int ftl_context(void)
{
	unsigned char out[16];
	unsigned long size = 10;
	mach_port_t conn = 0, svc = IOServiceGetMatchingService(0, IOServiceMatching("AppleNANDFTL"));
	int r = !svc || IOServiceOpen(svc, mach_task_self_, 0, &conn) || !conn;
	if (!r) {
		r = IOConnectCallStructMethod(conn, 0x10000200, 0, 0, out, &size);
		IOServiceClose(conn);
	}
	if (svc)
		IOObjectRelease(svc);
	return r;
}

/* syslogd, paused (SIGSTOP) from the context set to the sleep: the power
 * manager's message about the sleep would reach its store on the NAND and make
 * the set stale.  Its pid, or 0. */
static int syslogd;

static void syslogd_pause(int stop)
{
	char text[16] = {0};
	if (stop && !syslogd) {
		int fd = open("/var/run/syslog.pid", 0);
		if (fd >= 0) {
			read(fd, text, sizeof(text) - 1);
			close(fd);
			syslogd = atoi(text);
		}
	}
	if (syslogd > 1)
		kill(syslogd, stop ? 17 : 19);	/* SIGSTOP, SIGCONT */
}

/* Returns IOPMSleepSystem's result: 0 when the sleep is under way.  Nothing is
 * printed between the context set and a sleep under way: the output reaches a
 * log file, and a NAND write would make the set stale. */
static int sleep_system(void)
{
	/* The power manager wakes the iPad one second after it is asleep.  The
	 * calendar wakes are the fallback: one that comes due while iOS falls
	 * asleep is missed, so they are spaced; any wake after the hook starts
	 * the payload. */
	int relative = 1;
	mach_port_t root = IOServiceGetMatchingService(0, IOServiceMatching("IOPMrootDomain"));
	int w = root ? IORegistryEntrySetCFProperty(root,
			CFStringCreateWithCString(0, "WakeRelativeToSleep", 0x08000100),
			CFNumberCreate(0, 3 /* SInt32 */, &relative)) : -1;
	static const unsigned char after[] = {6, 12, 20, 30, 45, 60, 90, 120};
	void *type = CFStringCreateWithCString(0, "wake", 0x08000100);
	void *id = CFStringCreateWithCString(0, "local.k48ap", 0x08000100);
	double now = CFAbsoluteTimeGetCurrent();
	int n = 0;
	for (u32 i = 0; i < sizeof(after); i++)
		n += !IOPMSchedulePowerEvent(CFDateCreate(0, now + after[i]), id, type);
	printf("wake %d s after the sleep: %s; %d wake timers scheduled\n", relative, w ? "refused" : "set", n);
	fflush(0);
	syslogd_pause(1);
	sync();
	sleep(1);
	int f = ftl_context();
	int r = IOPMSleepSystem(IOPMFindPowerManagement(0));
	if (r || f) {
		printf("FTL context set %s; IOPMSleepSystem: %d\n", f ? "NOT written" : "written", r);
		fflush(0);
	}
	return r;
}

/* The images the stub copies into place: where they go, and the first one
 * it starts. */
static struct image {
	const char *name;
	u32 buf, len, dst;
} images[3];
static u32 nimages;

static int is_dest(u32 pa, u32 len)
{
	for (u32 i = 0; i < nimages; i++)
		if (overlaps(pa, len, images[i].dst, (images[i].len + PAGE - 1) & ~(PAGE - 1)))
			return 1;
	return 0;
}

static void add_image(const char *name, const char *path, u32 dst)
{
	struct image *im = &images[nimages];
	if (load(path, &im->buf, &im->len))
		fail(name, 0);
	im->name = name;
	im->dst = dst;
	nimages++;
}

/* The payload goes to 0x40000000 and iBEC to 0x41000000, which it leaves
 * for 0x5ff00000. IBEC "-": the stub starts the payload itself (display
 * left off). IBSS given: it goes to 0x42000000, which it leaves for SRAM,
 * and the stub starts it; it then starts the iBEC (ios/bootchain/derive.py). */
static int boot(const char *stub_path, const char *ibec_path, const char *payload_path,
		const char *ibss_path)
{
	u32 stub, stub_len, orig[2], saved[2], hook[2], block = ~0u, tramp, n = 0, next = 0, pages = 0;
	u32 *table, table_len, entry;
	if (load(stub_path, &stub, &stub_len) || stub_len > STUB_TABLE)
		fail("reading the stub", 0);
	if (ibec_path[0] == '-' && !ibec_path[1]) {
		add_image("reading the payload", payload_path, PAYLOAD_DST);
		entry = PAYLOAD_DST;
	} else {
		/* iBEC's RAM clear is patched out, so the payload is staged in
		 * place (ios/bootchain/derive.py). */
		add_image("reading the payload", payload_path, PAYLOAD_STAGE);
		if (images[0].len > PAYLOAD_STAGE_MAX)
			fail("payload larger than the 8 MiB below the staged iBEC", (int)images[0].len);
		add_image("reading iBEC", ibec_path, IBEC_DST);
		entry = IBEC_DST;
	}
	if (ibss_path) {
		/* With IBEC "-", iBSS starts the payload at 0x40000000 itself
		 * (ios/bootchain/ibss-chain.S linked with ibss_target=0x40000000). */
		add_image("reading iBSS", ibss_path, IBSS_DST);
		entry = IBSS_DST;
	}
	for (u32 i = 0; i < nimages; i++)
		pages += (images[i].len + PAGE - 1) / PAGE;
	table_len = 8 + 8 * pages;
	if (STUB_TABLE + table_len > RUN)
		fail("page table too large", (int)table_len);
	if (vm_allocate(mach_task_self_, (u32 *)&table, table_len, 1))
		fail("vm_allocate table", 0);

	setup();
	tramp = find_tramp(orig);
	if (!tramp)
		fail("larm_init_tramp not found", 0);
	printf("larm_init_tramp at 0x%08x: %08x %08x\n", tramp, orig[0], orig[1]);
	/* iOS's free memory is fragmented after a while: a larger pool holds a
	 * contiguous 64 KiB block more often */
	static const u32 sizes[] = { 48, 80, 112 };
	for (u32 t = 0; t < sizeof(sizes) / sizeof(sizes[0]) && block == ~0u; t++) {
		if (t)
			unmap_pool();
		map_pool(sizes[t]);
		for (u32 b = PHYS_BASE; b + RUN <= PHYS_BASE + memsize && block == ~0u; b += RUN) {
			u32 k;
			if (is_dest(b, RUN))
				continue;
			for (k = 0; k < RUN_PAGES; k++)
				if (!owner[(b - PHYS_BASE) / PAGE + k])
					break;
			if (k == RUN_PAGES)
				block = b;
		}
	}
	if (block == ~0u)
		fail("no free 64 KiB block in the pool", 0);
	for (u32 k = 0; k < RUN_PAGES; k++)
		keep[owner[(block - PHYS_BASE) / PAGE + k] - 1u] = 1;

	/* Data pages: owned, outside the block and every destination. */
	table[0] = pages;
	table[1] = entry;
	for (u32 i = 0; i < nimages; i++) {
		struct image *im = &images[i];
		for (u32 o = 0; o < im->len; o += PAGE) {
			while (next < npages && (!phys[next] || keep[next] || is_dest(phys[next], PAGE)))
				next++;
			if (next == npages)
				fail("pool too small for the boot images", 0);
			keep[next] = 1;
			for (u32 b = 0; b < PAGE; b += 4)
				*(volatile u32 *)(pool + next * PAGE + b) = 0;
			copy((void *)(pool + next * PAGE), (void *)(im->buf + o),
			     im->len - o < PAGE ? im->len - o : PAGE);
			table[2 + 2 * n] = im->dst + o;
			table[3 + 2 * n] = phys[next];
			n++;
		}
		printf("%s: %u bytes to 0x%08x\n", im->name + 8, im->len, im->dst);
	}
	block_write(block, 0, (void *)stub, stub_len);
	block_write(block, STUB_TABLE, table, table_len);
	/* The spare pages stay wired, tagged with their physical address, for
	 * iBEC's hook to map which RAM survives iBSS and iBEC starting up. */
	for (u32 i = 0; i < npages; i++)
		if (!keep[i] && phys[i]) {
			*(volatile u32 *)(pool + i * PAGE) = phys[i] ^ MAP_MAGIC;
			keep[i] = 1;
		}
	release_unkept();
	printf("%u pages; stub at 0x%08x starts 0x%08x\n", n, block, entry);

	/* ldr pc, [pc, #-4]; .word block */
	hook[0] = 0xe51ff004;
	hook[1] = block;
	saved[0] = orig[0];
	saved[1] = orig[1];
	if (vm_write(kernel, tramp, (u32)hook, 8))
		fail("writing the wake hook", 0);
	kread(tramp, orig, 8);
	if (orig[0] != hook[0] || orig[1] != hook[1])
		fail("wake hook did not stick", 0);
	printf("wake hook installed\n");
	/* iOS refuses to sleep (kIOReturnNotPermitted) until its boot is
	 * declared complete; a refused sleep is retried, then the hook comes
	 * out again and this returns an error, so that nothing staged here can
	 * start on a later, unrelated wake. */
	for (u32 i = 0; sleep_system(); i++) {
		if (i == 4) {
			if (vm_write(kernel, tramp, (u32)saved, 8))
				fail("removing the wake hook", 0);
			kread(tramp, orig, 8);
			if (orig[0] != saved[0] || orig[1] != saved[1])
				fail("the wake hook did not come out", 0);
			syslogd_pause(0);
			printf("iOS refused to sleep: wake hook removed\n");
			fflush(0);
			exit(1);
		}
		sleep(5);
	}
	/* The pages stay wired as long as this process runs. */
	for (;;)
		sleep(3600);
}

static void hold(u32 mib)
{
	u32 block;
	setup();
	map_pool(mib);
	block = find_block(0, 0, 0, 0);
	if (block == ~0u)
		fail("no 64 KiB-aligned contiguous block in the pool; try a larger pool", 0);
	for (u32 k = 0; k < RUN_PAGES; k++) {
		u32 i = owner[(block - PHYS_BASE) / PAGE + k] - 1u;
		keep[i] = 1;
		for (u32 o = 0; o < PAGE; o += 4)
			*(volatile u32 *)(pool + i * PAGE + o) = 0;
	}
	release_unkept();
	printf("phys 0x%08x\n", block);
	fflush(0);
	for (;;)
		sleep(3600);
}

/* The virtual address that the level-1 table at L1 maps to physical PA,
 * or 0. Short descriptors: (super)sections, small and large pages. */
static u32 translate(u32 l1, u32 pa)
{
	for (u32 i = 0; i < 0x1000; i++) {
		u32 e = rd(l1 + i * 4);
		if ((e & 3) == 2 && (e & (1 << 18))) {
			if ((e & 0xff000000) == (pa & 0xff000000))
				return (i & ~15u) << 20 | (pa & 0xffffff);
		} else if ((e & 3) == 2) {
			if ((e & 0xfff00000) == (pa & 0xfff00000))
				return i << 20 | (pa & 0xfffff);
		} else if ((e & 3) == 1) {
			u32 l2 = e & 0xfffffc00;
			if (l2 < PHYS_BASE || l2 >= PHYS_BASE + memsize)
				continue;
			for (u32 j = 0; j < 256; j++) {
				u32 p = rd(l2 + j * 4);
				if ((p & 2) && (p & 0xfffff000) == (pa & 0xfffff000))
					return i << 20 | j << 12 | (pa & 0xfff);
				if ((p & 3) == 1 && (p & 0xffff0000) == (pa & 0xffff0000))
					return i << 20 | (j & ~15u) << 12 | (pa & 0xffff);
			}
		}
	}
	return 0;
}

/* MMIO is not in the linear map: find a level-1 translation table that maps
 * PHYS (each process's table shares the kernel half; the entry for
 * 0x88000000 maps 0x48000000 as a (super)section or a page table) and
 * read or write words there. OFFSET reads, OFFSET=VALUE writes. */
static int mmio(int argc, char **argv)
{
	u32 target = (u32)strtoul(argv[2], 0, 16), l1 = 0, va = 0;
	setup();
	for (u32 t = 0; t < memsize && !va; t += 0x4000) {
		u32 e = rd(PHYS_BASE + t + 0x880 * 4), l2 = e & 0xfffffc00;
		if ((e & 0xfff00003) == 0x48000002 ||
		    ((e & 3) == 1 && l2 >= PHYS_BASE && l2 < PHYS_BASE + memsize &&
		     (rd(l2) & 0xfffff002) == 0x48000002 && (rd(l2 + 4) & 0xfffff002) == 0x48001002)) {
			l1 = PHYS_BASE + t;
			va = translate(l1, target);
			printf("level-1 table at 0x%08x: 0x%08x %s 0x%08x\n", l1, target,
			       va ? "is mapped at" : "not mapped", va);
		}
	}
	if (!l1)
		fail("no level-1 table found", 0);
	for (int k = 3; va && k < argc; k++) {
		char *eq = 0;
		u32 off = (u32)strtoul(argv[k], &eq, 16), w = 0, got = 0;
		kern_return_t kr;
		if (*eq == '=') {
			w = (u32)strtoul(eq + 1, 0, 16);
			kr = vm_write(kernel, va + off, (u32)&w, 4);
			printf("  +0x%03x <- %08x%s\n", off, w, kr ? " (write failed)" : "");
			continue;
		}
		kr = vm_read_overwrite(kernel, va + off, 4, (u32)&w, &got);
		printf("  +0x%03x: %08x%s\n", off, w, kr ? " (read failed)" : "");
	}
	return 0;
}

static int regions(int argc, char **argv)
{
	u32 addr = argc > 2 ? (u32)strtoul(argv[2], 0, 16) : VIRT_BASE;
	u32 size = 0, depth = 0, info[32], count, n = 0;
	setup();
	while (n++ < 40) {
		u32 ptr = 0, cnt = 0, w = 0, got = 0;
		int a, b;
		count = 17;
		if (vm_region_recurse_64(kernel, &addr, &size, &depth, info, &count))
			break;
		a = vm_read(kernel, addr, PAGE, &ptr, &cnt);
		b = vm_read_overwrite(kernel, addr, 4, (u32)&w, &got);
		printf("0x%08x-0x%08x prot %u/%u depth %u vm_read %d vm_read_overwrite %d\n",
		       addr, addr + size, info[0], info[1], depth, a, b);
		if (!a)
			vm_deallocate(mach_task_self_, ptr, cnt);
		addr += size;
	}
	fflush(0);
	return 0;
}

int main(int argc, char **argv)
{
	signal(SIGHUP, SIG_IGN);
	if (argc > 4 && argv[1][0] == 'b')
		return boot(argv[2], argv[3], argv[4], argc > 5 ? argv[5] : 0);
	if (argc > 1 && argv[1][0] == 's') {
		sleep_system();
		return 0;
	}
	if (argc > 2 && argv[1][0] == 'p') {
		u32 a = (u32)strtoul(argv[2], 0, 16), w[4] = {0};
		if (a < PHYS_BASE || a % 4)
			fail("address", 0);
		setup();
		if (kread(a - PHYS_BASE + VIRT_BASE, w, 16))
			fail("vm_read_overwrite", 0);
		printf("0x%08x: %08x %08x %08x %08x\n", a, w[0], w[1], w[2], w[3]);
		return 0;
	}
	if (argc > 2 && argv[1][0] == 'm')
		return mmio(argc, argv);
	if (argc > 1 && argv[1][0] == 'r')
		return regions(argc, argv);
	hold(argc > 1 ? (u32)atoi(argv[1]) : 48);
	return 0;
}
