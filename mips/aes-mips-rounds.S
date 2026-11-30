/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AES round bodies for MIPS32r2. Column macros are endian-specific
 * and live in aes-mips-mac.S next to this file.
 *
 * Copyright (C) 2026 Denis Iurev <denis.yuriev@icloud.com>
 */

#include "aes-mips-mac.S"

	.text
	.set	push
	.set	noreorder
	.set	noat
	.set	mips32r2

	.align	5
aes_enc_rounds:
	.globl	aes_mips_e256
aes_mips_e256:
.Le256:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 0
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 1
	.globl	aes_mips_e192
aes_mips_e192:
.Le192:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 2
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 3
	.globl	aes_mips_e128
aes_mips_e128:
.Le128:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 4
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 5
	.globl	aes_mips_e128_r2
aes_mips_e128_r2:
.Le128_r2:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 6
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 7
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 8
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 9
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 10
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 11
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 12
	enc_last t5, t6, t7, t8, s0, s1, s2, s3

	.align	5
aes_dec_rounds:
	.globl	aes_mips_d256
aes_mips_d256:
.Ld256:
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 0
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 1
	.globl	aes_mips_d192
aes_mips_d192:
.Ld192:
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 2
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 3
	.globl	aes_mips_d128
aes_mips_d128:
.Ld128:
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 4
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 5
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 6
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 7
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 8
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 9
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 10
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 11
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 12
	dec_last t5, t6, t7, t8, s0, s1, s2, s3

#ifdef TOOLCHAIN_SUPPORTS_DSP
	.set	push
	.set	dsp

	.align	5
aes_enc_rounds_dsp:
	.globl	aes_mips_e256d
aes_mips_e256d:
.Le256d:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 0
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 1
	.globl	aes_mips_e192d
aes_mips_e192d:
.Le192d:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 2
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 3
	.globl	aes_mips_e128d
aes_mips_e128d:
.Le128d:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 4
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 5
	.globl	aes_mips_e128d_r2
aes_mips_e128d_r2:
.Le128d_r2:
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 6
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 7
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 8
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 9
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 10
	enc_round t5, t6, t7, t8, s0, s1, s2, s3, 11
	enc_round s0, s1, s2, s3, t5, t6, t7, t8, 12
	lui	s3, %hi(crypto_aes_sbox)
	addiu	s3, s3, %lo(crypto_aes_sbox)
	lcol_dsp s0, t5, t6, t7, t8, 224, 1, s3
	lcol_dsp s1, t6, t7, t8, t5, 228, 1, s3
	lcol_dsp s2, t7, t8, t5, t6, 232, 1, s3
	srl	$1, t8, 24
	ins	t0, $1, 2, 8
	move	t8, s3
	ext	$1, t5, 16, 8
	ext	v0, t6, 8, 8
	andi	v1, t7, 0xff
	lbux	s3, v1(t8)
	lbux	v0, v0(t8)
	lbux	$1, $1(t8)
	lbu	v1, 1(t0)
	ins	s3, v0, 8, 8
	lw	v0, 236(t4)
	ins	s3, $1, 16, 8
	ins	s3, v1, 24, 8
	jr	ra
	xor	s3, s3, v0

	.align	5
aes_dec_rounds_dsp:
	.globl	aes_mips_d256d
aes_mips_d256d:
.Ld256d:
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 0
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 1
	.globl	aes_mips_d192d
aes_mips_d192d:
.Ld192d:
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 2
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 3
	.globl	aes_mips_d128d
aes_mips_d128d:
.Ld128d:
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 4
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 5
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 6
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 7
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 8
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 9
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 10
	dec_round t5, t6, t7, t8, s0, s1, s2, s3, 11
	dec_round s0, s1, s2, s3, t5, t6, t7, t8, 12
	lui	s3, %hi(crypto_aes_inv_sbox)
	addiu	s3, s3, %lo(crypto_aes_inv_sbox)
	lcol_dsp s0, t5, t8, t7, t6, 224, 4096, s3
	lcol_dsp s1, t6, t5, t8, t7, 228, 4096, s3
	lcol_dsp s2, t7, t6, t5, t8, 232, 4096, s3
	srl	$1, t8, 24
	ins	t0, $1, 2, 8
	move	t8, s3
	ext	$1, t7, 16, 8
	ext	v0, t6, 8, 8
	andi	v1, t5, 0xff
	lbux	s3, v1(t8)
	lbux	v0, v0(t8)
	lbux	$1, $1(t8)
	lbu	v1, 4096(t0)
	ins	s3, v0, 8, 8
	lw	v0, 236(t4)
	ins	s3, $1, 16, 8
	ins	s3, v1, 24, 8
	jr	ra
	xor	s3, s3, v0

	.set	pop
#endif

	.set	pop
