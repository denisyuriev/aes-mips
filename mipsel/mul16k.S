/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * 16 KiB GHASH multiply for MIPS 1004Kc, little-endian.
 *
 * The accumulator and every table row are the 16-byte GHASH block as it
 * sits in memory: word m is the native lw of bytes 4m..4m+3, so the
 * input block is xored in without a byte swap. ghash-tab.c lists the
 * field, the basis and the bit order.
 *
 * Plane q (tab + 4096 * q) is x^(32q) * H and takes the bytes of word q.
 * Step s, from 3 down to 0, looks up byte s of all four words:
 *   Z = S3;  Z = Z * x^8 ^ S2;  Z = Z * x^8 ^ S1;  Z = Z * x^8 ^ S0
 * Z * x^8 moves byte n to n + 1. Byte 15 falls out of the top of w[3]
 * and its reduction is one lhu from ghash_xda_mem, xored into w[0].
 * That is eleven instructions against twelve for the x^32 shifts.
 *
 * The table is 4 KiB-aligned. a1, a2, a3, t6 keep that base; each byte
 * replaces bits 4..11, which is tab + (byte << 4). Plane and column
 * offsets stay in the load immediate. ghash_xda_mem is 512-aligned and
 * its byte goes into bits 1..8 of rp the same way.
 *
 * ghash_mips_mul_16k reads the index bytes with lbu from the
 * accumulator. The blocks entry keeps the block in s0-s3, takes the
 * bytes with srl and folds the last step into s0-s3. Its loop takes two
 * blocks per pass, and an odd nblocks enters at the second one. Each
 * pass issues pref 0 at pair + 60 and the entry one at src + 28: for any
 * 4-byte-aligned src every line past the first block is asked for at
 * least one block before its first lw. Hint 0 needs no bounds check: it
 * does not fault on 4K, 24K, 74K and 1004K. Callers of the blocks entry
 * pass nblocks >= 2 and a 4-byte-aligned src.
 *
 * Copyright (C) 2026 Denis Iurev <denis.yuriev@icloud.com>
 */

#include <asm/asm.h>
#include <asm/regdef.h>

/*
 * Column c of the four rows. into is 1 on the first step, whose
 * accumulator is zero: the fold is written straight into acc. Later
 * steps XOR into dest (acc itself, or s0-s3 on the last blocks step).
 * Clobbers t7, t8, t9, v1.
 */
.macro col_xor acc, c, into, dest, hold=0
	lw	t7, (\c * 4)(a1)
	lw	t8, (4096 + \c * 4)(a2)
	lw	t9, (8192 + \c * 4)(a3)
	lw	v1, (12288 + \c * 4)(t6)
	xor	t7, t7, t8
	xor	t9, t9, v1
	.if \into
	xor	\acc, t7, t9
	.else
	xor	t7, t7, t9
	.if \hold == 0
	xor	\dest, \acc, t7
	.endif
	.endif
.endm

.macro rows_fold c0, c1, c2, c3, into, dst, hold=0
	.if \dst
	col_xor	\c0, 0, \into, s0
	col_xor	\c1, 1, \into, s1
	col_xor	\c2, 2, \into, s2
	col_xor	\c3, 3, \into, s3, \hold
	.else
	col_xor	\c0, 0, \into, \c0
	col_xor	\c1, 1, \into, \c1
	col_xor	\c2, 2, \into, \c2
	col_xor	\c3, 3, \into, \c3
	.endif
.endm

/*
 * Z = (r0, r1, r2, r3) times x^8. The product is (r1, r2, r3, n3): each
 * word takes its own low 24 bits and the top byte of the word below.
 * The byte that leaves r3 indexes ghash_xda_mem at rp. Clobbers t5.
 */
.macro x8_mem r0, r1, r2, r3, n3, rp
	srl	t5, \r3, 24
	srl	\n3, \r2, 24
	ins	\n3, \r3, 8, 24
	ins	\rp, t5, 1, 8
	srl	\r3, \r1, 24
	ins	\r3, \r2, 8, 24
	srl	\r2, \r0, 24
	ins	\r2, \r1, 8, 24
	lhu	t5, 0(\rp)
	sll	\r1, \r0, 8
	xor	\r1, \r1, t5
.endm

/* Byte s of s0-s3 into the four table pointers. Clobbers t4. */
.macro idx_reg s
	.if \s
	srl	t4, s0, \s * 8
	ins	a1, t4, 4, 8
	srl	t4, s1, \s * 8
	ins	a2, t4, 4, 8
	srl	t4, s2, \s * 8
	ins	a3, t4, 4, 8
	srl	t4, s3, \s * 8
	ins	t6, t4, 4, 8
	.else
	ins	a1, s0, 4, 8
	ins	a2, s1, 4, 8
	ins	a3, s2, 4, 8
	ins	t6, s3, 4, 8
	.endif
.endm

/* Byte s of each accumulator word at a0. Clobbers t7, t8. */
.macro idx_mem s
	lbu	t7, \s(a0)
	lbu	t8, (4 + \s)(a0)
	ins	a1, t7, 4, 8
	lbu	t7, (8 + \s)(a0)
	ins	a2, t8, 4, 8
	lbu	t8, (12 + \s)(a0)
	ins	a3, t7, 4, 8
	ins	t6, t8, 4, 8
.endm

/*
 * One block at off(s4) into s0-s3. second is 1 for the second block of
 * a pass: it issues the pass's pref and leaves its last xor to the
 * caller's delay slot. AT holds ghash_xda_mem.
 */
.macro block16 off, second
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
	idx_reg	3
	rows_fold t0, t1, t2, t3, 1, 0
	x8_mem	t0, t1, t2, t3, v0, AT
	idx_reg	2
	rows_fold t1, t2, t3, v0, 0, 0
	x8_mem	t1, t2, t3, v0, t0, AT
	idx_reg	1
	rows_fold t2, t3, v0, t0, 0, 0
	x8_mem	t2, t3, v0, t0, t1, AT
	idx_reg	0
	rows_fold t3, v0, t0, t1, 0, 1, \second
.endm

	.text
	.align	5
LEAF(ghash_mips_mul_16k)
	.set	push
	.set	noreorder

	/*
	 * a0 accumulator, a1 table on entry
	 * a1,a2,a3,t6  table pointers, t4 ghash_xda_mem
	 * t0..t3,v0    accumulator, rotating; t3,v0,t0,t1 at the end
	 */
	lbu	t7, 3(a0)
	lbu	t8, 7(a0)
	move	a2, a1
	move	a3, a1
	move	t6, a1
	ins	a1, t7, 4, 8
	lbu	t7, 11(a0)
	ins	a2, t8, 4, 8
	lbu	t8, 15(a0)
	lui	t4, %hi(ghash_xda_mem)
	ins	a3, t7, 4, 8
	ins	t6, t8, 4, 8
	addiu	t4, t4, %lo(ghash_xda_mem)
	rows_fold t0, t1, t2, t3, 1, 0
	x8_mem	t0, t1, t2, t3, v0, t4
	idx_mem	2
	rows_fold t1, t2, t3, v0, 0, 0
	x8_mem	t1, t2, t3, v0, t0, t4
	idx_mem	1
	rows_fold t2, t3, v0, t0, 0, 0
	x8_mem	t2, t3, v0, t0, t1, t4
	idx_mem	0
	rows_fold t3, v0, t0, t1, 0, 0

	sw	t3, 0(a0)
	sw	v0, 4(a0)
	sw	t0, 8(a0)
	jr	ra
	sw	t1, 12(a0)
	.set	pop
END(ghash_mips_mul_16k)

	.align	5
NESTED(ghash_mips_mul_16k_blocks, 32, ra)
	.set	push
	.set	noreorder
	.set	noat

	/*
	 * a0 accumulator, a1 table, a2 src, a3 nblocks (>= 2).
	 * s0..s3 running block, s4 pair, s5 end of src, AT ghash_xda_mem.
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
	move	t6, a1
	lui	AT, %hi(ghash_xda_mem)
	bnez	t4, 2f
	addiu	AT, AT, %lo(ghash_xda_mem)

1:
	block16	0, 0
2:
	block16	16, 1
	addiu	s4, s4, 32
	bne	s4, s5, 1b
	xor	s3, t1, t7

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
	.set	pop
END(ghash_mips_mul_16k_blocks)
