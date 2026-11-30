@ SPDX-License-Identifier: GPL-2.0-only
@ Entry for iOS 5 executables, which have LC_UNIXTHREAD and no crt1:
@ argc at sp, argv after it.
	.text
	.arm
	.p2align 2
	.globl	start
start:
	ldr	r0, [sp]
	add	r1, sp, #4
	bic	sp, sp, #7
	blx	_main
	blx	_exit
