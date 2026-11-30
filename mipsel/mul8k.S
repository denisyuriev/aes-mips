/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * 8 KiB GHASH multiply for MIPS 1004Kc, little-endian.
 *
 * The accumulator and every table row are the 16-byte GHASH block as it
 * sits in memory: word m is the native lw of bytes 4m..4m+3, so the
 * input block is xored in without a byte swap. ghash-tab.c lists the
 * field, the basis and the bit order.
 *
 * Plane 0 (table) is H and takes bytes 0..7. Plane 1 (table + 4096) is
 * x^64 * H and takes bytes 8..15. Step s, from 7 down to 0, looks up
 * bytes s and 8 + s, and every step but the first multiplies the
 * accumulator by x^8 before the XOR. Byte 15 falls out of the top of
 * w[3]; its reduction is one lhu from ghash_xda_mem, xored into w[0].
 *
 * Both table pointers are copies of the 4 KiB-aligned base. A byte index
 * is bits 4..11 (ins), and the plane offset stays in the lw immediate.
 * ghash_xda_mem is 512-aligned and takes its byte in bits 1..8 of a1.
 *
 * The blocks entry folds the last step into s0-s3. Its loop takes two
 * blocks per pass, and an odd nblocks enters at the second one. Each
 * pass issues pref 0 at pair + 60 and the entry one at src + 28: for any
 * 4-byte-aligned src every line past the first block is asked for at
 * least one block before its first lw. Hint 0 needs no bounds check: it
 * does not fault on 4K, 24K, 74K and 1004K. The one-block leaf reads the
 * index bytes with lbu and does not prefetch: the accumulator is 16
 * bytes.
 *
 * ghash_mips_mul_8k(acc, tab)
 * ghash_mips_mul_8k_blocks(acc, tab, src, nblocks)  nblocks >= 2, src aligned 4
 *
 * Copyright (C) 2026 Denis Iurev <denis.yuriev@icloud.com>
 */

#include <asm/regdef.h>

/* Columns c and c + 1 of the two rows into d0 and d1. Clobbers t7, t8, t9, v1. */
.macro col_pair c, d0=t7, d1=t9
	lw	t7, (\c * 4)(a2)
	lw	t8, (4096 + \c * 4)(a3)
	lw	t9, (\c * 4 + 4)(a2)
	lw	v1, (4096 + \c * 4 + 4)(a3)
	xor	\d0, t7, t8
	xor	\d1, t9, v1
.endm

/*
 * into is 1 on the first step: the sums go straight into the accumulator.
 * dst is 1 on the last blocks step, which writes s0-s3. hold is 1 when
 * the last xor is the caller's delay slot.
 */
.macro rows2_fold c0, c1, c2, c3, into, dst, hold=0
	.if \into
	col_pair 0, \c0, \c1
	col_pair 2, \c2, \c3
	.elseif \dst
	col_pair 0
	xor	s0, \c0, t7
	xor	s1, \c1, t9
	col_pair 2
	xor	s2, \c2, t7
	.if \hold == 0
	xor	s3, \c3, t9
	.endif
	.else
	col_pair 0
	xor	\c0, \c0, t7
	xor	\c1, \c1, t9
	col_pair 2
	xor	\c2, \c2, t7
	xor	\c3, \c3, t9
	.endif
.endm

/*
 * Z = (r0, r1, r2, r3) times x^8. The product is (r1, r2, r3, n3): each
 * word takes its own low 24 bits and the top byte of the word below.
 * The byte that leaves r3 indexes ghash_xda_mem at a1. Clobbers t5.
 */
.macro x8_mem r0, r1, r2, r3, n3
	srl	t5, \r3, 24
	srl	\n3, \r2, 24
	ins	\n3, \r3, 8, 24
	ins	a1, t5, 1, 8
	srl	\r3, \r1, 24
	ins	\r3, \r2, 8, 24
	srl	\r2, \r0, 24
	ins	\r2, \r1, 8, 24
	lhu	t5, 0(a1)
	sll	\r1, \r0, 8
	xor	\r1, \r1, t5
.endm

/* Byte b of lo into the plane 0 pointer, of hi into plane 1. Clobbers t4. */
.macro idx_reg lo, hi, b
	.if \b
	srl	t4, \lo, \b * 8
	ins	a2, t4, 4, 8
	srl	t4, \hi, \b * 8
	ins	a3, t4, 4, 8
	.else
	ins	a2, \lo, 4, 8
	ins	a3, \hi, 4, 8
	.endif
.endm

/* Bytes s and 8 + s of the accumulator at a0. Clobbers t7, t8. */
.macro idx_mem s
	lbu	t7, \s(a0)
	lbu	t8, (8 + \s)(a0)
	ins	a2, t7, 4, 8
	ins	a3, t8, 4, 8
.endm

/*
 * One block at off(s4) into s0-s3. second is 1 for the second block of
 * a pass: it issues the pass's pref and leaves its last xor to the
 * caller's delay slot.
 */
.macro block8 off, second
	lw	t4, \off(s4)
	lw	t5, (\off + 4)(s4)
	lw	t8, (\off + 8)(s4)
	lw	t7, (\off + 12)(s4)
	xor	s0, s0, t4
	xor	s1, s1, t5
	xor	s2, s2, t8
	xor	s3, s3, t7
	.if \second
	pref	0, 60(s4)
	.endif
	idx_reg	s1, s3, 3
	rows2_fold t0, t1, t2, t3, 1, 0
	x8_mem	t0, t1, t2, t3, v0
	idx_reg	s1, s3, 2
	rows2_fold t1, t2, t3, v0, 0, 0
	x8_mem	t1, t2, t3, v0, t0
	idx_reg	s1, s3, 1
	rows2_fold t2, t3, v0, t0, 0, 0
	x8_mem	t2, t3, v0, t0, t1
	idx_reg	s1, s3, 0
	rows2_fold t3, v0, t0, t1, 0, 0
	x8_mem	t3, v0, t0, t1, t2
	idx_reg	s0, s2, 3
	rows2_fold v0, t0, t1, t2, 0, 0
	x8_mem	v0, t0, t1, t2, t3
	idx_reg	s0, s2, 2
	rows2_fold t0, t1, t2, t3, 0, 0
	x8_mem	t0, t1, t2, t3, v0
	idx_reg	s0, s2, 1
	rows2_fold t1, t2, t3, v0, 0, 0
	x8_mem	t1, t2, t3, v0, t0
	idx_reg	s0, s2, 0
	rows2_fold t2, t3, v0, t0, 0, 1, \second
.endm

	.text
	.set	mips32r2
	.set	noreorder

	.align	5
	.globl	ghash_mips_mul_8k
	.ent	ghash_mips_mul_8k
ghash_mips_mul_8k:
	/*
	 * a0 accumulator, a1 table on entry, then ghash_xda_mem
	 * a2,a3        table pointers
	 * t0..t3,v0    accumulator, rotating; t2,t3,v0,t0 at the end
	 */
	lbu	t7, 7(a0)
	lbu	t8, 15(a0)
	move	a2, a1
	move	a3, a1
	ins	a2, t7, 4, 8
	ins	a3, t8, 4, 8
	lui	a1, %hi(ghash_xda_mem)
	addiu	a1, a1, %lo(ghash_xda_mem)
	rows2_fold t0, t1, t2, t3, 1, 0
	x8_mem	t0, t1, t2, t3, v0
	idx_mem	6
	rows2_fold t1, t2, t3, v0, 0, 0
	x8_mem	t1, t2, t3, v0, t0
	idx_mem	5
	rows2_fold t2, t3, v0, t0, 0, 0
	x8_mem	t2, t3, v0, t0, t1
	idx_mem	4
	rows2_fold t3, v0, t0, t1, 0, 0
	x8_mem	t3, v0, t0, t1, t2
	idx_mem	3
	rows2_fold v0, t0, t1, t2, 0, 0
	x8_mem	v0, t0, t1, t2, t3
	idx_mem	2
	rows2_fold t0, t1, t2, t3, 0, 0
	x8_mem	t0, t1, t2, t3, v0
	idx_mem	1
	rows2_fold t1, t2, t3, v0, 0, 0
	x8_mem	t1, t2, t3, v0, t0
	idx_mem	0
	rows2_fold t2, t3, v0, t0, 0, 0
	sw	t2, 0(a0)
	sw	t3, 4(a0)
	sw	v0, 8(a0)
	jr	ra
	sw	t0, 12(a0)
	.end	ghash_mips_mul_8k

	.align	5
	.globl	ghash_mips_mul_8k_blocks
	.ent	ghash_mips_mul_8k_blocks
ghash_mips_mul_8k_blocks:
	/*
	 * a0 accumulator, a1 table then ghash_xda_mem, a2 src, a3 nblocks.
	 * s0..s3 running block, s4 pair, s5 end of src.
	 * An odd nblocks starts at pair src - 16 and enters at 2.
	 */
	addiu	sp, sp, -32
	pref	0, 28(a2)
	sw	s0, 0(sp)
	sw	s1, 4(sp)
	sw	s2, 8(sp)
	sw	s3, 12(sp)
	sw	s4, 16(sp)
	sw	s5, 20(sp)
	lw	s0, 0(a0)
	lw	s1, 4(a0)
	lw	s2, 8(a0)
	lw	s3, 12(a0)
	andi	t4, a3, 1
	sll	a3, a3, 4
	sll	t4, t4, 4
	addu	s5, a2, a3
	subu	s4, a2, t4
	move	a2, a1
	move	a3, a1
	lui	a1, %hi(ghash_xda_mem)
	bnez	t4, 2f
	addiu	a1, a1, %lo(ghash_xda_mem)

1:
	block8	0, 0
2:
	block8	16, 1
	addiu	s4, s4, 32
	bne	s4, s5, 1b
	xor	s3, t0, t9

	sw	s0, 0(a0)
	sw	s1, 4(a0)
	sw	s2, 8(a0)
	sw	s3, 12(a0)
	lw	s0, 0(sp)
	lw	s1, 4(sp)
	lw	s2, 8(sp)
	lw	s3, 12(sp)
	lw	s4, 16(sp)
	lw	s5, 20(sp)
	jr	ra
	addiu	sp, sp, 32
	.end	ghash_mips_mul_8k_blocks
