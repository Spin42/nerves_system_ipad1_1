@ SPDX-License-Identifier: GPL-2.0-only
@ iBEC's auto-boot hook (iOS 5.1.1 iBoot-1219.62.15 for k48ap). It takes the
@ place of the bgcolor, setpicture and go commands (0x5ff00eb4-0x5ff00fab,
@ USB commands this route never uses), and the boot-command table entry
@ "upgrade", renamed "fsboot", points here (ios/bootchain/derive.py).
@
@ ios/hold/k48ap-hold.c staged the Linux payload at 0x40000000, which iBEC no
@ longer clears (ios/bootchain/derive.py). Before using it,
@ the hook draws on iBoot's framebuffer which RAM survived iBSS and iBEC
@ starting up: the loader tagged its free pages with their physical address
@ xor MAP_MAGIC; screen row r covers 256 KiB from 0x40000000 + r * 256 KiB,
@ 12 pixels per 4 KiB page, a surviving tagged page in green. The bottom
@ rows show the verdict on the payload: green intact, red overwritten.
@ Intact: 8 MiB are copied to 0x40000000 and started through iBEC's jump
@ routine, as "go" does; boot/trampoline.S then paints the screen blue.
	.syntax	unified
	.thumb
	.section .text.start, "ax"
	.thumb_set ibec_jump, 0x5ff14e38	@ iBEC's jump routine (Thumb), used by "go"
	.equ	MAP_MAGIC, 0x4b34386d		@ ios/hold/k48ap-hold.c
	.equ	FB, 0x4f6fc000			@ 768 x 1024 x 4, stride 3072
	.equ	GREEN, 0x0000ff00
	.equ	RED, 0x00ff0000
	.global	_start
	.thumb_func
_start:
	@ 170 s to look at the screen before the watchdog returns to iOS.
	ldr	r3, =0xbf102020			@ WDT
	ldr	r2, [r3]			@ the 24 MHz count
	ldr	r1, =170 * 24000000
	add	r2, r2, r1
	str	r2, [r3, #4]			@ bite at
	movs	r2, #4				@ reset enable
	str	r2, [r3, #12]

	@ The map.
	ldr	r4, =0x40000000
	ldr	r5, =FB
	ldr	r6, =MAP_MAGIC
	mov	r7, r5
	ldr	r2, =GREEN
1:	ldr	r0, [r4]
	eors	r0, r0, r4
	cmp	r0, r6
	bne	3f
	movs	r1, #11
2:	str.w	r2, [r7, r1, lsl #2]
	subs	r1, r1, #1
	bpl	2b
3:	add.w	r4, r4, #4096
	adds	r7, r7, #48
	cmp	r4, r5
	bne	1b

	@ The verdict, rows 1000 to 1023.
	ldr	r4, =0x40000000			@ staged payload (iBEC no longer clears it)
	ldr	r0, [r4]
	ldr	r1, =0xf10c00c0			@ cpsid if, boot/trampoline.S
	cmp	r0, r1
	ite	eq
	ldreq	r2, =GREEN
	ldrne	r2, =RED
	ldr	r3, =FB + 1000 * 3072
	add.w	r5, r3, #24 * 3072
4:	str	r2, [r3], #4
	cmp	r3, r5
	bne	4b
	cmp	r0, r1
	bne	.				@ wait for the watchdog

	ldr	r5, =0x40000000
	add.w	r6, r4, #0x800000
5:	ldm	r4!, {r0-r3}
	stm	r5!, {r0-r3}
	cmp	r4, r6
	bne	5b
	movs	r0, #0				@ boot type: none in particular
	ldr	r1, =0x40000000
	movs	r2, #0
	bl	ibec_jump			@ does not return
	.ltorg
