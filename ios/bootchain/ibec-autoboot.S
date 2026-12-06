@ SPDX-License-Identifier: GPL-2.0-only
@ iBEC's auto-boot hook (iOS 5.1.1 iBoot-1219.62.15 for k48ap). It takes the
@ place of the bgcolor, setpicture and go commands (0x5ff00eb4-0x5ff00fab,
@ USB commands this route never uses), and the boot-command table entry
@ "upgrade", renamed "fsboot", points here (ios/bootchain/derive.py).
@
@ ios/hold/k48ap-hold.c staged the Linux payload at 0x40000000, which iBEC no
@ longer clears (ios/bootchain/derive.py). Intact (the trampoline's first
@ instruction in place): 8 MiB are copied to 0x40000000 and started through
@ iBEC's jump routine, as "go" does, and the screen is left as it is.
@ Overwritten: the bottom rows of iBoot's framebuffer turn red, and the
@ watchdog returns to iOS.
	.syntax	unified
	.thumb
	.section .text.start, "ax"
	.thumb_set ibec_jump, 0x5ff14e38	@ iBEC's jump routine (Thumb), used by "go"
	.equ	FB, 0x4f6fc000			@ 768 x 1024 x 4, stride 3072
	.equ	RED, 0x00ff0000
	.global	_start
	.thumb_func
_start:
	@ The watchdog returns to iOS in 170 s unless the kernel's driver takes it
	@ over (boot/trampoline.S sets it again).
	ldr	r3, =0xbf102020			@ WDT
	ldr	r2, [r3]			@ the 24 MHz count
	ldr	r1, =170 * 24000000
	add	r2, r2, r1
	str	r2, [r3, #4]			@ bite at
	movs	r2, #4				@ reset enable
	str	r2, [r3, #12]

	@ The payload's first instruction; overwritten: rows 1000 to 1023 red.
	ldr	r4, =0x40000000			@ staged payload (iBEC no longer clears it)
	ldr	r0, [r4]
	ldr	r1, =0xf10c00c0			@ cpsid if, boot/trampoline.S
	cmp	r0, r1
	beq	6f
	ldr	r2, =RED
	ldr	r3, =FB + 1000 * 3072
	add.w	r5, r3, #24 * 3072
4:	str	r2, [r3], #4
	cmp	r3, r5
	bne	4b
	b	.				@ wait for the watchdog
6:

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
