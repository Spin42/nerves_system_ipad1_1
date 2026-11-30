@ SPDX-License-Identifier: GPL-2.0-only
@ Replaces iBSS's DFU loop (from 0x840008f0, iOS 5.1.1 iBoot-1219.62.15
@ for k48ap; 0x840008ee becomes a nop): after its platform set-up, instead
@ of asking for DFU and loading the image sent over USB, iBSS starts the
@ iBEC that ios/hold/stub.S already put at 0x41000000, through its own jump
@ routine with the boot type it uses for the next stage (2).
	.syntax	unified
	.thumb
	.section .text.start, "ax"
	.thumb_set ibss_jump, 0x84007b3c	@ iBSS's jump routine (Thumb)
	.global	_start
	.thumb_func
_start:
	@ The watchdog to 95 s: the time until iOS is back shows that iBSS
	@ got this far (see ios/hold/stub.S).
	ldr	r3, =0xbf102020			@ WDT
	ldr	r0, [r3]			@ the 24 MHz count
	ldr	r1, =95 * 24000000
	add	r0, r0, r1
	str	r0, [r3, #4]			@ bite at
	movs	r0, #4				@ reset enable
	str	r0, [r3, #12]
	movs	r0, #2				@ boot type: next iBoot stage
	ldr	r1, =ibss_target		@ iBEC, or the payload (ios/bootchain/derive.py)
	movs	r2, #0
	bl	ibss_jump			@ does not return
	.ltorg
