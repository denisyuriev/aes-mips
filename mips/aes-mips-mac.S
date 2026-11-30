/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Column macros for the AES round bodies. Endian-specific.
 *
 * Copyright (C) 2026 Denis Iurev <denis.yuriev@icloud.com>
 */

#include <asm/regdef.h>

	/* One T-table column: dst = T0[w0.b0] ^ T1[w1.b1] ^ T2[w2.b2] ^ T3[w3.b3] ^ k. Byte 0 is bits 31:24. */
	.macro	tcol dst, w0, w1, w2, w3, koff
	srl	$1, \w0, 24
	ins	t0, $1, 2, 8
	srl	$1, \w1, 16
	ins	t1, $1, 2, 8
	srl	$1, \w2, 8
	ins	t2, $1, 2, 8
	ins	t3, \w3, 2, 8
	lw	\dst, 0(t0)
	lw	v0, 1024(t1)
	lw	$1, 2048(t2)
	lw	v1, 3072(t3)
	xor	\dst, \dst, v0
	lw	v0, \koff(t4)
	xor	\dst, \dst, $1
	xor	\dst, \dst, v1
	xor	\dst, \dst, v0
	.endm

	/*
	 * Last-round column: one S-box byte per input word, then the key.
	 * S[w0.b0] lands in bits 31:24 so sw matches memory order. w3's
	 * low byte is AES byte 3 and needs no shift.
	 */
	.macro	lcol dst, w0, w1, w2, w3, koff, boff, ret=0
	srl	$1, \w0, 24
	ins	t0, $1, 2, 8
	srl	$1, \w1, 16
	ins	t1, $1, 2, 8
	srl	$1, \w2, 8
	ins	t2, $1, 2, 8
	ins	t3, \w3, 2, 8
	lbu	v1, \boff(t0)
	lbu	$1, \boff(t1)
	lbu	v0, \boff(t2)
	lbu	\dst, \boff(t3)
	ins	\dst, v0, 8, 8
	lw	v0, \koff(t4)
	ins	\dst, $1, 16, 8
	ins	\dst, v1, 24, 8
	.if	\ret
	jr	ra
	.endif
	xor	\dst, \dst, v0
	.endm

	.macro	enc_round i0, i1, i2, i3, o0, o1, o2, o3, r
	tcol	\o0, \i0, \i1, \i2, \i3, 16*\r+16
	tcol	\o1, \i1, \i2, \i3, \i0, 16*\r+20
	tcol	\o2, \i2, \i3, \i0, \i1, 16*\r+24
	tcol	\o3, \i3, \i0, \i1, \i2, 16*\r+28
	.endm

	.macro	dec_round i0, i1, i2, i3, o0, o1, o2, o3, r
	tcol	\o0, \i0, \i3, \i2, \i1, 16*\r+16
	tcol	\o1, \i1, \i0, \i3, \i2, 16*\r+20
	tcol	\o2, \i2, \i1, \i0, \i3, 16*\r+24
	tcol	\o3, \i3, \i2, \i1, \i0, 16*\r+28
	.endm

	.macro	enc_last i0, i1, i2, i3, o0, o1, o2, o3
	lcol	\o0, \i0, \i1, \i2, \i3, 224, 1
	lcol	\o1, \i1, \i2, \i3, \i0, 228, 1
	lcol	\o2, \i2, \i3, \i0, \i1, 232, 1
	lcol	\o3, \i3, \i0, \i1, \i2, 236, 1, 1
	.endm

	.macro	dec_last i0, i1, i2, i3, o0, o1, o2, o3
	lcol	\o0, \i0, \i3, \i2, \i1, 224, 4096
	lcol	\o1, \i1, \i0, \i3, \i2, 228, 4096
	lcol	\o2, \i2, \i1, \i0, \i3, 232, 4096
	lcol	\o3, \i3, \i2, \i1, \i0, 236, 4096, 1
	.endm

	.macro	load_addr reg, sym
	lui	\reg, %hi(\sym)
	addiu	\reg, \reg, %lo(\sym)
	.endm

	.macro	load_tables sym
	load_addr t0, \sym
	move	t1, t0
	move	t2, t0
	move	t3, t0
	.endm

	/*
	 * a0 = ctx on entry. Leaves a0 = schedule (ctx + koff), t4 = key cursor,
	 * t9 = round entry for the key length. fast, when not 0, is the byte
	 * offset of the AES-256 word of another triple: CTR (24), CBC-MAC (36),
	 * ECB encrypt (48), ECB decrypt (60), CBC encrypt (72) or CBC decrypt
	 * (84). The word for this key length is stored at OFF_FAST(sp).
	 *
	 * slot is 0 for encryption and 12 for decryption. Twenty-four words at
	 * aes_mips_round_entry: six round entries, three CTR loop entries,
	 * three CBC-MAC loop entries, then ECB and CBC encrypt and decrypt,
	 * three keys each. A mode that is not built stores 0.
	 * init copies the DSP table over this one when the CPU has DSP r1.
	 */
	.macro	pick_entry koff, slot, fast=0, primed=0
	.if	\primed == 0
	lw	v0, 480(a0)
	.endif
	addiu	a0, a0, \koff
	lui	t9, %hi(aes_mips_round_entry)
	addiu	t9, t9, %lo(aes_mips_round_entry)
	sltiu	v1, v0, 17
	bnez	v1, 101f
	sltiu	v1, v0, 25
	bnez	v1, 102f
	move	t4, a0
	.if	\fast
	lw	v1, \fast+0(t9)
	sw	v1, OFF_FAST(sp)
	.endif
	b	103f
	lw	t9, \slot+0(t9)
102:
	.if	\fast
	lw	v1, \fast+4(t9)
	sw	v1, OFF_FAST(sp)
	.endif
	lw	t9, \slot+4(t9)
	b	103f
	addiu	t4, a0, -32
101:
	.if	\fast
	lw	v1, \fast+8(t9)
	sw	v1, OFF_FAST(sp)
	.endif
	lw	t9, \slot+8(t9)
	addiu	t4, a0, -64
103:
	.endm

	.macro	load_round0_key
	lw	s4, 0(a0)
	lw	s5, 4(a0)
	lw	s6, 8(a0)
	lw	s7, 12(a0)
	.endm

	/* s0-s2 = block ^ round key 0 (s4-s6); s3 is left for the jalr slot */
	.macro	load_whiten base
	lw	s0, 0(\base)
	lw	s1, 4(\base)
	lw	s2, 8(\base)
	lw	s3, 12(\base)
	xor	s0, s0, s4
	xor	s1, s1, s5
	xor	s2, s2, s6
	.endm

	.macro	store_block base
	sw	s0, 0(\base)
	sw	s1, 4(\base)
	sw	s2, 8(\base)
	sw	s3, 12(\base)
	.endm

	/* s0-s3 ^= 16 bytes at \off(\base) */
	.macro	xor_mem base, off
	lw	v0, \off+0(\base)
	lw	v1, \off+4(\base)
	lw	$1, \off+8(\base)
	xor	s0, s0, v0
	lw	v0, \off+12(\base)
	xor	s1, s1, v1
	xor	s2, s2, $1
	xor	s3, s3, v0
	.endm

	/* tcol, but the round-key word is already in a register. Byte 0 is bits 31:24. */
	.macro	tcol_rk dst, w0, w1, w2, w3, rk
	srl	$1, \w0, 24
	ins	t0, $1, 2, 8
	srl	$1, \w1, 16
	ins	t1, $1, 2, 8
	srl	$1, \w2, 8
	ins	t2, $1, 2, 8
	ins	t3, \w3, 2, 8
	lw	\dst, 0(t0)
	lw	v0, 1024(t1)
	lw	$1, 2048(t2)
	lw	v1, 3072(t3)
	xor	\dst, \dst, v0
	xor	\dst, \dst, $1
	xor	\dst, \dst, v1
	xor	\dst, \dst, \rk
	.endm

	/* Column 0 of round 1 without T3[byte 15]: that term changes per block. */
	.macro	tcol3 dst, w0, w1, w2, rk
	srl	$1, \w0, 24
	ins	t0, $1, 2, 8
	srl	$1, \w1, 16
	ins	t1, $1, 2, 8
	srl	$1, \w2, 8
	ins	t2, $1, 2, 8
	lw	\dst, 0(t0)
	lw	v0, 1024(t1)
	lw	v1, 2048(t2)
	xor	\dst, \dst, v0
	xor	\dst, \dst, v1
	xor	\dst, \dst, \rk
	.endm

	/*
	 * Last-round column. Byte 0 stays in the T-table and is packed
	 * into bits 31:24. Bytes 1..3 are lbux; S[byte 3] lands in bits 7:0.
	 */
	.macro	lcol_dsp dst, w0, w1, w2, w3, koff, boff, sbox
	srl	$1, \w0, 24
	ins	t0, $1, 2, 8
	ext	$1, \w1, 16, 8
	ext	v0, \w2, 8, 8
	andi	v1, \w3, 0xff
	lbux	\dst, v1(\sbox)
	lbux	v0, v0(\sbox)
	lbux	$1, $1(\sbox)
	lbu	v1, \boff(t0)
	ins	\dst, v0, 8, 8
	lw	v0, \koff(t4)
	ins	\dst, $1, 16, 8
	ins	\dst, v1, 24, 8
	xor	\dst, \dst, v0
	.endm

