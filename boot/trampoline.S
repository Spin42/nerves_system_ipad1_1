@ SPDX-License-Identifier: GPL-2.0-only
@ Placed at 0x40000000, where iBEC's "go" jumps, followed by a zImage with
@ its device tree appended, then the initramfs. iBEC jumps with the MMU and
@ caches on; the kernel's decompressor needs both off. Before the jump it
@ arms the watchdog, sets up UART0 for the early console and copies the
@ initramfs to INITRD_PHYS, out of the decompressed kernel's way.
@
@ The last 16 bytes of the trampoline's 4 KiB are a header that
@ boot/make-boot-image.py fills in: "IRD1", the initramfs's offset in the
@ payload, its length, 0.
	.arch	armv7-a
	.syntax	unified
	.arm

#define INITRD_PHYS	0x48000000	/* the device tree's linux,initrd-start */
#define IRD1_MAGIC	0x31445249	/* "IRD1" */

#ifndef RESTART_SECONDS
#define RESTART_SECONDS 150		/* at most 178: a 32-bit count at 24 MHz */
#endif
#define STR_(x) #x
#define STR(x) STR_(x)
#define RESTART_STRING STR(RESTART_SECONDS)

#define WDT		0xbf102020
#define WDT_CUR		0x00
#define WDT_BITE	0x04
#define WDT_CTRL	0x0c
#define WDT_RESET_EN	0x04
/* PMGR clock gates in openiBoot's numbering (UART0 is the iOS device
 * tree's 0x41); all three read 0x2ff (on) under iOS. */
#define CLOCK_GATE(n)	(0xbf101010 + (n) * 4)
#define GATE_UART0	0x30
#define GATE_USB_OTG	0x18
#define GATE_USB_PHY	0x1d
/* USB PHY control (otgphyctrl), names from openiBoot */
#define USB_PHY		0x86000000
#define OPHYPWR		0x00
#define OPHYCLK		0x04
#define ORSTCON		0x08
#define OPHYUNK1	0x1c
#define OPHYUNK2	0x44
#define OPHYUNK4	0x60
/* delay() counts the 24 MHz timebase */
#define DELAY_10US	240
#define DELAY_20US	480
#define DELAY_1MS	24000
#define UART0		0x82500000
#define UART_ULCON	0x00
#define UART_UCON	0x04
#define UART_UFCON	0x08
#define UART_UFSTAT	0x18
#define UART_UTXH	0x20
#define UART_UBAUD	0x28
#define UFSTAT_TXFULL	(1 << 9)
#define UCON_RX_POLL	(1 << 0)
#define UCON_TX_POLL	(1 << 2)
#define UCON_UCLK1	(3 << 10)
/* iOS runs UART0 at 9600 with divisor 25 from clock source 3. */
#define UART_CLOCK	4000000
#ifndef UART_BAUD
#define UART_BAUD	9600
#endif
#define BAUD_STRING	STR(UART_BAUD)
/* GPIO pin 0x1107, UART0 TX on the dock connector: 0xa30 after reset,
 * 0xa32 (output enabled) while iOS's serial port works. */
#define GPIO_UART0_TX	(0xbfa00000 + (0x11 * 8 + 7) * 4)
#define GPIO_UART0_TX_CFG 0xa32
	.section .text.start, "ax"
	.global	_start
_start:
	cpsid	if
	@ Clean and invalidate the data cache to the point of coherency, by
	@ set and way, as in the ARMv7 Architecture Reference Manual.
	mrc	p15, 1, r0, c0, c0, 1		@ CLIDR
	ands	r3, r0, #0x07000000
	mov	r3, r3, lsr #23			@ level of coherency * 2
	beq	finished
	mov	r10, #0
loop1:
	add	r2, r10, r10, lsr #1
	mov	r1, r0, lsr r2
	and	r1, r1, #7
	cmp	r1, #2
	blt	skip
	mcr	p15, 2, r10, c0, c0, 0		@ CSSELR
	isb
	mrc	p15, 1, r1, c0, c0, 0		@ CCSIDR
	and	r2, r1, #7
	add	r2, r2, #4
	movw	r4, #0x3ff
	ands	r4, r4, r1, lsr #3
	clz	r5, r4
	movw	r7, #0x7fff
	ands	r7, r7, r1, lsr #13
loop2:
	mov	r9, r4
loop3:
	orr	r11, r10, r9, lsl r5
	orr	r11, r11, r7, lsl r2
	mcr	p15, 0, r11, c7, c14, 2		@ DCCISW
	subs	r9, r9, #1
	bge	loop3
	subs	r7, r7, #1
	bge	loop2
skip:
	add	r10, r10, #2
	cmp	r3, r10
	bgt	loop1
finished:
	mov	r10, #0
	mcr	p15, 2, r10, c0, c0, 0
	dsb
	isb
	mrc	p15, 0, r0, c1, c0, 0		@ SCTLR
	bic	r0, r0, #0x1			@ MMU
	bic	r0, r0, #0x4			@ data cache
	bic	r0, r0, #0x1000			@ instruction cache
	bic	r0, r0, #0x800			@ branch prediction
	mcr	p15, 0, r0, c1, c0, 0
	mov	r0, #0
	mcr	p15, 0, r0, c7, c5, 0		@ ICIALLU
	mcr	p15, 0, r0, c7, c5, 6		@ BPIALL
	mcr	p15, 0, r0, c8, c7, 0		@ TLBIALL
	dsb
	isb

	@ The 512 KiB L2 cache, which iBEC leaves off, set as the iOS kernel sets
	@ it: the auxiliary control register first, while the cache is off. The
	@ loop above wrote back what it held; invalidate it, as its contents are
	@ undefined until it has been on.
	mrc	p15, 0, r0, c1, c0, 1		@ ACTLR
	bic	r0, r0, #0x2			@ L2EN
	mcr	p15, 0, r0, c1, c0, 1
	isb
	mov	r1, #2				@ level 2, set 0, way 0
7:	mcr	p15, 0, r1, c7, c6, 2		@ DCISW
	add	r1, r1, #0x40			@ 1024 sets of 64 bytes
	tst	r1, #0x10000
	beq	7b
	bic	r1, r1, #0x10000
	adds	r1, r1, #0x20000000		@ 8 ways
	bcc	7b
	dsb
	mrc	p15, 1, r1, c9, c0, 2		@ L2 auxiliary control
	bic	r1, r1, #0x20000000
	bic	r1, r1, #0x1c0			@ tag RAM latency
	bic	r1, r1, #0xf			@ data RAM latency
	orr	r1, r1, #0x10000000
	orr	r1, r1, #0x600000		@ write allocation
	mcr	p15, 1, r1, c9, c0, 2
	orr	r0, r0, #0x2			@ L2EN
	mcr	p15, 0, r0, c1, c0, 1
	isb

	@ Arm the watchdog so that the iPad resets, and returns to iOS, after
	@ RESTART_SECONDS unless the kernel's watchdog driver, which finds it
	@ running, takes it over: a kernel that hangs before that ends there.
	@ The block is the A5's wdt v1 (bite when the 24 MHz counter reaches
	@ BITE with RESET_EN set); the A4 publishes the same version.
	ldr	r4, =WDT
	ldr	r0, [r4, #WDT_CUR]
	ldr	r1, =RESTART_SECONDS * 24000000
	add	r0, r0, r1
	str	r0, [r4, #WDT_BITE]
	mov	r0, #WDT_RESET_EN
	str	r0, [r4, #WDT_CTRL]

	@ UART0 and its dock TX pin as iOS sets them when its serial port
	@ works (read back from iOS): the pin's output enabled, clock gate on,
	@ 8N1, polled TX and RX from clock source 3 (about 4 MHz), FIFOs
	@ reset and enabled, UART_BAUD.
	ldr	r4, =GPIO_UART0_TX
	ldr	r0, =GPIO_UART0_TX_CFG
	str	r0, [r4]
	ldr	r4, =CLOCK_GATE(GATE_UART0)
	bl	gate_on
	@ The USB OTG controller and its PHY, for the Linux gadget; iBEC used
	@ them last and leaves them on, this only makes sure.
	ldr	r4, =CLOCK_GATE(GATE_USB_OTG)
	bl	gate_on
	ldr	r4, =CLOCK_GATE(GATE_USB_PHY)
	bl	gate_on
	@ The PHY as iOS programs it (read back from iOS), with openiBoot's
	@ order and delays: iBEC's auto-boot path never starts USB.
	ldr	r4, =USB_PHY
	mov	r0, #0x3e0
	str	r0, [r4, #OPHYUNK4]
	mov	r0, #6				@ PLL and XO power-down bits, as iOS
	str	r0, [r4, #OPHYPWR]
	str	r0, [r4, #OPHYUNK1]
	ldr	r0, =0x733
	str	r0, [r4, #OPHYUNK2]
	mov	r0, #DELAY_10US
	bl	delay
	ldr	r0, [r4, #OPHYCLK]
	bic	r0, r0, #3
	orr	r0, r0, #1			@ 24 MHz reference
	str	r0, [r4, #OPHYCLK]
	ldr	r0, [r4, #ORSTCON]
	orr	r0, r0, #1			@ PHY software reset
	str	r0, [r4, #ORSTCON]
	mov	r0, #DELAY_20US
	bl	delay
	ldr	r0, [r4, #ORSTCON]
	bic	r0, r0, #1
	str	r0, [r4, #ORSTCON]
	ldr	r0, =DELAY_1MS
	bl	delay
	ldr	r4, =UART0
	mov	r0, #3
	str	r0, [r4, #UART_ULCON]
	ldr	r0, =UCON_UCLK1 | UCON_TX_POLL | UCON_RX_POLL
	str	r0, [r4, #UART_UCON]
	mov	r0, #7
	str	r0, [r4, #UART_UFCON]
	mov	r0, #1
	str	r0, [r4, #UART_UFCON]
	mov	r0, #(UART_CLOCK / (UART_BAUD * 16) - 1)
	str	r0, [r4, #UART_UBAUD]
	adr	r5, banner
2:	ldrb	r0, [r5], #1
	cmp	r0, #0
	beq	4f
	mov	r2, #0x100000
3:	ldr	r1, [r4, #UART_UFSTAT]
	tst	r1, #UFSTAT_TXFULL
	subsne	r2, r2, #1
	bne	3b
	str	r0, [r4, #UART_UTXH]
	b	2b
4:
	@ The initramfs to INITRD_PHYS, in blocks of 32 bytes: the kernel
	@ decompresses itself over the payload. Nothing to copy without the
	@ header or with a length of 0.
	ldr	r4, =ird1
	ldr	r0, [r4]
	ldr	r1, =IRD1_MAGIC
	cmp	r0, r1
	bne	6f
	ldr	r1, [r4, #8]
	cmp	r1, #0
	beq	6f
	ldr	r0, [r4, #4]
	ldr	r2, =_start
	add	r0, r0, r2
	ldr	r2, =INITRD_PHYS
5:	ldmia	r0!, {r3, r5-r11}
	stmia	r2!, {r3, r5-r11}
	subs	r1, r1, #32
	bhi	5b
6:
	@ The kernel's entry convention: r0 = 0, r1 = ~0 (no machine number,
	@ a device tree), r2 = 0 (the appended device tree is used).
	mov	r0, #0
	mvn	r1, #0
	mov	r2, #0
	ldr	pc, =zimage

	@ Switch on the clock gate whose register r4 points to and wait, bounded,
	@ until it reports the new state in bits 4-7.
gate_on:
	ldr	r0, [r4]
	orr	r0, r0, #0xf
	str	r0, [r4]
	mov	r2, #0x100000
1:	ldr	r0, [r4]
	and	r1, r0, #0xf
	ubfx	r0, r0, #4, #4
	cmp	r0, r1
	subsne	r2, r2, #1
	bne	1b
	bx	lr

	@ Spin r0 iterations of the 24 MHz counter (watchdog block, +0).
delay:
	ldr	r1, =WDT
	ldr	r2, [r1, #WDT_CUR]
1:	ldr	r3, [r1, #WDT_CUR]
	sub	r3, r3, r2
	cmp	r3, r0
	blo	1b
	bx	lr
	.ltorg
banner:
	.ascii	"\r\n\r\nk48ap trampoline: UART0 at "
	.ascii	BAUD_STRING
	.ascii	", watchdog reset in "
	.ascii	RESTART_STRING
	.asciz	" s, starting Linux\r\n"
	.org	4096 - 16
ird1:
	.ascii	"IRD1"
	.word	0, 0, 0
zimage:
