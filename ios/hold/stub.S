@ SPDX-License-Identifier: GPL-2.0-only
@ First code after iOS's wake: ios/hold/k48ap-hold.c makes larm_init_tramp jump
@ here, physical addresses, MMU off. iOS left the boot images in pages of
@ its process, wherever they were; this copies them into place and starts
@ the first one. Position independent: it runs from wherever the holder
@ found room.
@
@ The holder puts the table at offset 256:
@   word 0     number of pages
@   word 1     entry point
@   then       per page: destination, source (4 KiB each)
@ No destination overlaps a source or this block, so the order is free.
	.arch	armv7-a
	.syntax	unified
	.arm

#define WDT		0xbf102020	/* as in boot/trampoline.S */
#define WDT_CUR		0x00
#define WDT_BITE	0x04
#define WDT_CTRL	0x0c
#define WDT_RESET_EN	0x04
	.section .text.start, "ax"
	.global	_start
_start:
	cpsid	if
	@ The watchdog first, so that a hang anywhere from here on still
	@ returns the iPad to iOS. Each stage sets its own deadline, so the
	@ time until iOS is back tells how far the boot got: 30 s here, 75 s
	@ when the copy is done, 120 s in iBEC's auto-boot hook
	@ (ios/bootchain/ibec-autoboot.S), 150 s in boot/trampoline.S, 170 s from Linux
	@ userspace.
	ldr	r0, =30 * 24000000
	bl	watchdog
	adr	r0, _start
	add	r0, r0, #256
	ldr	r1, [r0], #4			@ pages
	ldr	r2, [r0], #4			@ entry
1:	subs	r1, r1, #1
	bmi	3f
	ldr	r3, [r0], #4			@ destination
	ldr	r4, [r0], #4			@ source
	add	lr, r4, #4096
2:	ldm	r4!, {r5-r12}
	stm	r3!, {r5-r12}
	cmp	r4, lr
	bne	2b
	b	1b
3:	mov	r4, r2
	ldr	r0, =75 * 24000000
	bl	watchdog
	dsb
	mov	r0, #0
	mcr	p15, 0, r0, c7, c5, 0		@ ICIALLU
	mcr	p15, 0, r0, c7, c5, 6		@ BPIALL
	dsb
	isb
	bx	r4

	@ Reset the iPad r0 ticks of the 24 MHz timebase from now.
watchdog:
	ldr	r1, =WDT
	ldr	r2, [r1, #WDT_CUR]
	add	r2, r2, r0
	str	r2, [r1, #WDT_BITE]
	mov	r2, #WDT_RESET_EN
	str	r2, [r1, #WDT_CTRL]
	bx	lr
	.ltorg
	.balign	256, 0
