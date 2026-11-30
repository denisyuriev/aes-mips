/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 Denis Iurev <denis.yuriev@icloud.com>
 *
 * AES ECB/CBC/CTR for little-endian MIPS32r2.
 *
 * A native lw has AES byte 0 in bits 7:0. The free ins therefore
 * indexes byte 0 (plane T0). Gladman table words and aes_expandkey()
 * already keep that byte in the low 8 bits, so planes and the key
 * schedule are used as they stand. Block and IV words are plain lw/sw.
 * CTR word 3 is turned into a big-endian integer with wsbh and rotr
 * before it is incremented.
 *
 * One issue, in-order, IPC close to 1: speed is the instruction count.
 *
 * The table base is aligned to 1024, so bits 0..9 of the address are zero.
 * t0-t3 hold that base for the whole call. ins rewrites bits 2..9 with the
 * byte index and leaves the base alone, so no copy per lookup. Table loads
 * land in other registers. The lw displacement selects the plane
 * (0 / 1024 / 2048 / 3072).
 *
 * The state alternates between s0-s3 and t5-t8, so a round has no moves.
 * The rounds are unrolled; the round key is a constant displacement from
 * t4. AES-256 leaves t4 on the schedule. AES-192 and AES-128 point 32 and
 * 64 bytes before it, so every key length enters the same body. The last
 * round loads the S-box byte at +1 inside ft, or byte 0 of the fifth plane
 * of it (the inverse S-box), through the same t0-t3.
 *
 * Core (aes_enc_rounds / aes_dec_rounds, entered with jalr t9 or bal):
 *   in   s0-s3 whitened state, t0-t3 table base, t4 key cursor
 *   out  s0-s3
 *   uses $1, v0, v1, t5-t8
 *
 * Mode loops keep a0 key schedule, a1 dst, a2 src, a3 end, t9 entry,
 * and s4-s7 the first round key. CTR keeps s4-s6 as counter words 0..2
 * whitened with round key 0. s7 is counter word 3 after wsbh and rotr,
 * a big-endian integer incremented in place. A wrap of s7 carries into
 * words 2, 1, 0 and rebuilds s4-s6. Byte 15 is bits 7:0 of s7, so a
 * run of 256 blocks changes only that byte and CTR skips the first two
 * rounds. The fast loop is a copy per key length and enters at a
 * label (aes_mips_e192, aes_mips_e128 or aes_mips_e128_r2) with bal. One indirect jump per
 * run selects the copy. s8 is the IV pointer on the slow path and
 * round-key byte 15 on that run; the pointer is saved.
 * Blocks are 4-byte aligned. The last round has a DSP r1 copy (lbux);
 * init points the entry table at it when the CPU has DSP. No FPU, no
 * $gp, no $k0/$k1, no HI/LO. The first two rounds of each body stay
 * 512 bytes, so the fast-loop labels land where t9+512 used to.
 */

#include <asm/asm.h>
#include <asm/regdef.h>
#include "aes-mips-mac.S"

.equ	FRAMESZ, 72
.equ	OFF_RA, 36
.equ	OFF_CL, 40
/* CTR only. CBC uses OFF_CL for the saved ciphertext block. */
.equ	OFF_A0, 40
.equ	OFF_I0, 44
.equ	OFF_I1, 48
.equ	OFF_I2, 52
.equ	OFF_IV, 56
.equ	OFF_Z3, 60
/* CTR fast-loop entry, or the CBC-MAC loop entry. Not key material. */
.equ	OFF_FAST, 64

	.macro	save_frame
	addiu	sp, sp, -FRAMESZ
	sw	s0, 0(sp)
	sw	s1, 4(sp)
	sw	s2, 8(sp)
	sw	s3, 12(sp)
	sw	s4, 16(sp)
	sw	s5, 20(sp)
	sw	s6, 24(sp)
	sw	s7, 28(sp)
	sw	s8, 32(sp)
	sw	ra, OFF_RA(sp)
	.endm

	.macro	restore_frame
	lw	ra, OFF_RA(sp)
	lw	s0, 0(sp)
	lw	s1, 4(sp)
	lw	s2, 8(sp)
	lw	s3, 12(sp)
	lw	s4, 16(sp)
	lw	s5, 20(sp)
	lw	s6, 24(sp)
	lw	s7, 28(sp)
	lw	s8, 32(sp)
	jr	ra
	addiu	sp, sp, FRAMESZ
	.endm

	.data
	.align	2
	.globl	aes_mips_round_entry
aes_mips_round_entry:
	.word	aes_mips_e256
	.word	aes_mips_e192
	.word	aes_mips_e128
	.word	aes_mips_d256
	.word	aes_mips_d192
	.word	aes_mips_d128
#ifdef AES_MIPS_CTR_ASM
	.word	.Lctr_fast256
	.word	.Lctr_fast192
	.word	.Lctr_fast128
#else
	.word	0
	.word	0
	.word	0
#endif
#ifdef AES_MIPS_CCM
	.word	.Lmac256
	.word	.Lmac192
	.word	.Lmac128
#else
	.word	0
	.word	0
	.word	0
#endif
	.word	.Lecb_enc256
	.word	.Lecb_enc192
	.word	.Lecb_enc128
	.word	.Lecb_dec256
	.word	.Lecb_dec192
	.word	.Lecb_dec128
#ifdef AES_MIPS_CBC
	.word	.Lcbc_enc256
	.word	.Lcbc_enc192
	.word	.Lcbc_enc128
	.word	.Lcbc_dec256
	.word	.Lcbc_dec192
	.word	.Lcbc_dec128
#else
	.word	0
	.word	0
	.word	0
	.word	0
	.word	0
	.word	0
#endif
#ifdef TOOLCHAIN_SUPPORTS_DSP
	.globl	aes_mips_round_entry_dsp
aes_mips_round_entry_dsp:
	.word	aes_mips_e256d
	.word	aes_mips_e192d
	.word	aes_mips_e128d
	.word	aes_mips_d256d
	.word	aes_mips_d192d
	.word	aes_mips_d128d
#ifdef AES_MIPS_CTR_ASM
	.word	.Lctr_fast256d
	.word	.Lctr_fast192d
	.word	.Lctr_fast128d
#else
	.word	0
	.word	0
	.word	0
#endif
#ifdef AES_MIPS_CCM
	.word	.Lmac256d
	.word	.Lmac192d
	.word	.Lmac128d
#else
	.word	0
	.word	0
	.word	0
#endif
	.word	.Lecb_enc256d
	.word	.Lecb_enc192d
	.word	.Lecb_enc128d
	.word	.Lecb_dec256d
	.word	.Lecb_dec192d
	.word	.Lecb_dec128d
#ifdef AES_MIPS_CBC
	.word	.Lcbc_enc256d
	.word	.Lcbc_enc192d
	.word	.Lcbc_enc128d
	.word	.Lcbc_dec256d
	.word	.Lcbc_dec192d
	.word	.Lcbc_dec128d
#else
	.word	0
	.word	0
	.word	0
	.word	0
	.word	0
	.word	0
#endif
#endif
	.text
	.set	push
	.set	noreorder
	.set	noat
	.set	mips32r2

	/*
	 * Next source line, hint 4 (load_streamed, way 0). For a 16-byte
	 * block, 32(a2) names the same line as ((a2 + 64) & ~31) - 32.
	 * Hint 0 and 4 do not take a bounds check on 4K, 24K, 74K, 1004K.
	 */
	.macro	pref_fwd
	pref	4, 32(a2)
	.endm

	/*
	 * CBC decrypt walks down. -32(a2) names the same previous line as
	 * (a2 & ~31) - 32 when the block is 16-byte aligned.
	 */
	.macro	pref_back
	pref	4, -32(a2)
	.endm

	/* Multi-block ECB. One block stays on jalr. back is the epilogue. */
	.macro	ecb_bal target, back
.Lel_\@:
	pref_fwd
	load_whiten a2
	bal	\target
	xor	s3, s3, s7
	store_block a1
	addiu	a2, a2, 16
	bne	a2, a3, .Lel_\@
	addiu	a1, a1, 16
	b	\back
	nop
	.endm

	.align	5
NESTED(aes_mips_ecb_encrypt, FRAMESZ, ra)
	save_frame
	beqz	a3, .Lecb_enc_out
	lw	v0, 480(a0)
	pick_entry 0, 0, 48, 1
	load_round0_key
	load_tables aes_mips_ft_tab
	sll	a3, a3, 4
	addu	a3, a2, a3
	addiu	v0, a2, 16
	beq	v0, a3, .Lecb_enc_loop
	lw	v0, OFF_FAST(sp)
	jr	v0
	nop
.Lecb_enc_loop:
	pref_fwd
	load_whiten a2
	jalr	t9
	xor	s3, s3, s7
	store_block a1
	addiu	a2, a2, 16
	bne	a2, a3, .Lecb_enc_loop
	addiu	a1, a1, 16
	b	.Lecb_enc_out
	nop
.Lecb_enc256:
	ecb_bal aes_mips_e256, .Lecb_enc_out
.Lecb_enc192:
	ecb_bal aes_mips_e192, .Lecb_enc_out
.Lecb_enc128:
	ecb_bal aes_mips_e128, .Lecb_enc_out
#ifdef TOOLCHAIN_SUPPORTS_DSP
.Lecb_enc256d:
	ecb_bal aes_mips_e256d, .Lecb_enc_out
.Lecb_enc192d:
	ecb_bal aes_mips_e192d, .Lecb_enc_out
.Lecb_enc128d:
	ecb_bal aes_mips_e128d, .Lecb_enc_out
#endif
.Lecb_enc_out:
	restore_frame
END(aes_mips_ecb_encrypt)

	.align	5
NESTED(aes_mips_ecb_decrypt, FRAMESZ, ra)
	save_frame
	beqz	a3, .Lecb_dec_out
	lw	v0, 480(a0)
	pick_entry 240, 12, 60, 1
	load_round0_key
	load_tables aes_mips_it_tab
	sll	a3, a3, 4
	addu	a3, a2, a3
	addiu	v0, a2, 16
	beq	v0, a3, .Lecb_dec_loop
	lw	v0, OFF_FAST(sp)
	jr	v0
	nop
.Lecb_dec_loop:
	pref_fwd
	load_whiten a2
	jalr	t9
	xor	s3, s3, s7
	store_block a1
	addiu	a2, a2, 16
	bne	a2, a3, .Lecb_dec_loop
	addiu	a1, a1, 16
	b	.Lecb_dec_out
	nop
.Lecb_dec256:
	ecb_bal aes_mips_d256, .Lecb_dec_out
.Lecb_dec192:
	ecb_bal aes_mips_d192, .Lecb_dec_out
.Lecb_dec128:
	ecb_bal aes_mips_d128, .Lecb_dec_out
#ifdef TOOLCHAIN_SUPPORTS_DSP
.Lecb_dec256d:
	ecb_bal aes_mips_d256d, .Lecb_dec_out
.Lecb_dec192d:
	ecb_bal aes_mips_d192d, .Lecb_dec_out
.Lecb_dec128d:
	ecb_bal aes_mips_d128d, .Lecb_dec_out
#endif
.Lecb_dec_out:
	restore_frame
END(aes_mips_ecb_decrypt)

#ifdef AES_MIPS_CBC
	.macro	cbc_enc_bal target
.Lce_\@:
	pref_fwd
	xor_mem	a2, 0
	xor	s0, s0, s4
	xor	s1, s1, s5
	xor	s2, s2, s6
	bal	\target
	xor	s3, s3, s7
	store_block a1
	addiu	a2, a2, 16
	bne	a2, a3, .Lce_\@
	addiu	a1, a1, 16
	b	.Lcbc_enc_iv
	nop
	.endm

	.macro	cbc_dec_bal target
.Lcd_\@:
	pref_back
	load_whiten a2
	bal	\target
	xor	s3, s3, s7
	xor_mem	a2, -16
	store_block a1
	addiu	a2, a2, -16
	bne	a2, a3, .Lcd_\@
	addiu	a1, a1, -16
	b	.Lcbc_dec_first
	nop
	.endm

	/*
	 * The IV is loaded into s0-s3 below. After the first block the
	 * chain is the previous ciphertext, still in those registers.
	 */
	.align	5
NESTED(aes_mips_cbc_encrypt, FRAMESZ, ra)
	save_frame
	beqz	a3, .Lcbc_enc_out
	lw	s8, FRAMESZ+16(sp)
	pick_entry 0, 0, 72
	load_round0_key
	load_tables aes_mips_ft_tab
	sll	a3, a3, 4
	addu	a3, a2, a3
	lw	s0, 0(s8)
	lw	s1, 4(s8)
	lw	s2, 8(s8)
	lw	s3, 12(s8)
	addiu	v0, a2, 16
	beq	v0, a3, .Lcbc_enc_loop
	lw	v0, OFF_FAST(sp)
	jr	v0
	nop
.Lcbc_enc_loop:
	pref_fwd
	xor_mem	a2, 0
	xor	s0, s0, s4
	xor	s1, s1, s5
	xor	s2, s2, s6
	jalr	t9
	xor	s3, s3, s7
	store_block a1
	addiu	a2, a2, 16
	bne	a2, a3, .Lcbc_enc_loop
	addiu	a1, a1, 16
	b	.Lcbc_enc_iv
	nop
.Lcbc_enc256:
	cbc_enc_bal aes_mips_e256
.Lcbc_enc192:
	cbc_enc_bal aes_mips_e192
.Lcbc_enc128:
	cbc_enc_bal aes_mips_e128
#ifdef TOOLCHAIN_SUPPORTS_DSP
.Lcbc_enc256d:
	cbc_enc_bal aes_mips_e256d
.Lcbc_enc192d:
	cbc_enc_bal aes_mips_e192d
.Lcbc_enc128d:
	cbc_enc_bal aes_mips_e128d
#endif
.Lcbc_enc_iv:
	store_block s8
.Lcbc_enc_out:
	restore_frame
END(aes_mips_cbc_encrypt)
#endif

#ifdef AES_MIPS_CCM
	/*
	 * One copy per key length. bal is predicted; the indirect jump that
	 * picks the copy runs once per call. The bne slot prefetches the line
	 * the next iteration would have prefetched at its top. The exit takes
	 * one hint 4 past the buffer; hint 4 does not fault.
	 */
	.macro	mac_loop target
	pref_fwd
.Lml_\@:
	xor_mem	a2, 0
	xor	s0, s0, s4
	xor	s1, s1, s5
	xor	s2, s2, s6
	bal	\target
	xor	s3, s3, s7
	addiu	a2, a2, 16
	bne	a2, a3, .Lml_\@
	pref_fwd
	b	.Lcbc_mac_store
	sw	s0, 0(s8)
	.endm

	/* Same chain as CBC encrypt. Ciphertext is not stored. */
	.align	5
NESTED(aes_mips_cbc_mac, FRAMESZ, ra)
	save_frame
	beqz	a3, .Lcbc_mac_out
	move	s8, a1
	pick_entry 0, 0, 36
	load_round0_key
	load_tables aes_mips_ft_tab
	sll	a3, a3, 4
	addu	a3, a2, a3
	lw	v0, OFF_FAST(sp)
	lw	s0, 0(s8)
	lw	s1, 4(s8)
	lw	s2, 8(s8)
	jr	v0
	lw	s3, 12(s8)
.Lmac256:
	mac_loop aes_mips_e256
.Lmac192:
	mac_loop aes_mips_e192
.Lmac128:
	mac_loop aes_mips_e128
#ifdef TOOLCHAIN_SUPPORTS_DSP
.Lmac256d:
	mac_loop aes_mips_e256d
.Lmac192d:
	mac_loop aes_mips_e192d
.Lmac128d:
	mac_loop aes_mips_e128d
#endif
.Lcbc_mac_store:
	sw	s1, 4(s8)
	sw	s2, 8(s8)
	sw	s3, 12(s8)
.Lcbc_mac_out:
	restore_frame
END(aes_mips_cbc_mac)
#endif


#ifdef AES_MIPS_CBC
	/*
	 * Last block first: block i takes its chain from src[i - 1], which is
	 * still ciphertext even in place. Block 0 takes the IV. The last
	 * ciphertext block, the next IV, is copied to the stack before any
	 * store.
	 */
	.align	5
NESTED(aes_mips_cbc_decrypt, FRAMESZ, ra)
	save_frame
	beqz	a3, .Lcbc_dec_out
	lw	s8, FRAMESZ+16(sp)
	pick_entry 240, 12, 84
	load_round0_key
	load_tables aes_mips_it_tab
	addiu	a3, a3, -1
	sll	a3, a3, 4
	move	v0, a2
	addu	a2, a2, a3
	addu	a1, a1, a3
	move	a3, v0
	lw	v0, 0(a2)
	lw	v1, 4(a2)
	sw	v0, OFF_CL+0(sp)
	sw	v1, OFF_CL+4(sp)
	lw	v0, 8(a2)
	lw	v1, 12(a2)
	sw	v0, OFF_CL+8(sp)
	beq	a2, a3, .Lcbc_dec_first
	sw	v1, OFF_CL+12(sp)
	lw	v0, OFF_FAST(sp)
	jr	v0
	nop
.Lcbc_dec256:
	cbc_dec_bal aes_mips_d256
.Lcbc_dec192:
	cbc_dec_bal aes_mips_d192
.Lcbc_dec128:
	cbc_dec_bal aes_mips_d128
#ifdef TOOLCHAIN_SUPPORTS_DSP
.Lcbc_dec256d:
	cbc_dec_bal aes_mips_d256d
.Lcbc_dec192d:
	cbc_dec_bal aes_mips_d192d
.Lcbc_dec128d:
	cbc_dec_bal aes_mips_d128d
#endif
.Lcbc_dec_first:
	load_whiten a2
	jalr	t9
	xor	s3, s3, s7
	xor_mem	s8, 0
	store_block a1
	lw	v0, OFF_CL+0(sp)
	lw	v1, OFF_CL+4(sp)
	sw	v0, 0(s8)
	sw	v1, 4(s8)
	lw	v0, OFF_CL+8(sp)
	lw	v1, OFF_CL+12(sp)
	sw	v0, 8(s8)
	sw	v1, 12(s8)
.Lcbc_dec_out:
	restore_frame
END(aes_mips_cbc_decrypt)
#endif

#ifdef AES_MIPS_CTR_ASM
	/*
	 * s4-s6 = counter words 0..2 (as loaded, little-endian) ^ round key 0.
	 * s7 = counter word 3 in big-endian, incremented per block. A wrap of
	 * s7 carries into words 2, 1, 0; that path rebuilds s4-s6.
	 *
	 * Byte 15 is bits 7:0 of s7. It is the only counter byte that
	 * changes inside a run of 256 blocks, so rounds 1 and 2 collapse to
	 * one T3 lookup and four more. The run enters a per-key copy of the
	 * loop and that copy branches to the label two rounds in (aes_mips_e192,
	 * aes_mips_e128 or aes_mips_e128_r2). Fewer than two blocks left in the request or
	 * in the run stay on the full entry, jalr t9. Across that run
	 * a0/s4-s6/s8 hold X0/Z0-Z2/K; the schedule, the whitened words, the
	 * IV pointer and the loop entry sit in the frame. Z3 is loaded per
	 * block.
	 */
	.macro	ctr_carry sreg, koff, loaded=0
	.if	\loaded == 0
	lw	v1, \koff(a0)
	.endif
	xor	v0, \sreg, v1
	wsbh	v0, v0
	rotr	v0, v0, 16
	addiu	v0, v0, 1
	wsbh	$1, v0
	rotr	$1, $1, 16
	xor	\sreg, $1, v1
	.endm

	.macro	ctr_store
	lw	v0, 0(a2)
	lw	v1, 4(a2)
	lw	$1, 8(a2)
	xor	v0, v0, s0
	sw	v0, 0(a1)
	lw	v0, 12(a2)
	xor	v1, v1, s1
	sw	v1, 4(a1)
	xor	$1, $1, s2
	sw	$1, 8(a1)
	xor	v0, v0, s3
	sw	v0, 12(a1)
	.endm

	.macro	ctr_fast target
.Lcf_\@:
	andi	v0, s7, 0xff
	xor	v0, v0, s8
	ins	t3, v0, 2, 8
	lw	t8, OFF_Z3(sp)
	lw	v0, 3072(t3)
	pref_fwd
	xor	v0, v0, a0
	ins	t0, v0, 2, 8
	srl	$1, v0, 8
	ins	t1, $1, 2, 8
	srl	$1, v0, 16
	ins	t2, $1, 2, 8
	srl	v0, v0, 24
	ins	t3, v0, 2, 8
	lw	s0, 0(t0)
	lw	s1, 3072(t3)
	lw	s2, 2048(t2)
	lw	s3, 1024(t1)
	xor	s0, s0, s4
	xor	s1, s1, s5
	xor	s2, s2, s6
	bal	\target
	xor	s3, s3, t8
	ctr_store
	addiu	s7, s7, 1
	andi	v0, s7, 0xff
	beqz	v0, .Lfast_wrap
	addiu	a2, a2, 16
	bne	a2, a3, .Lcf_\@
	addiu	a1, a1, 16
	b	.Lctr_finish
	nop
	.endm

	.align	5
NESTED(aes_mips_ctr_crypt, FRAMESZ, ra)
	save_frame
	beqz	a3, .Lctr_out
	lw	s8, FRAMESZ+16(sp)
	pick_entry 0, 0, 24
	load_tables aes_mips_ft_tab
	sll	a3, a3, 4
	addu	a3, a2, a3
	lw	v0, 0(s8)
	lw	v1, 0(a0)
	lw	$1, 4(s8)
	xor	s4, v0, v1
	lw	v0, 4(a0)
	lw	v1, 8(s8)
	xor	s5, $1, v0
	lw	$1, 8(a0)
	lw	s7, 12(s8)
	xor	s6, v1, $1
	wsbh	s7, s7
	rotr	s7, s7, 16
	sw	s8, OFF_IV(sp)
	sw	a0, OFF_A0(sp)
	sw	s4, OFF_I0(sp)
	sw	s5, OFF_I1(sp)
	sw	s6, OFF_I2(sp)
.Lctr_dispatch:
	subu	v0, a3, a2
	srl	v0, v0, 4
	sltiu	v1, v0, 2
	bnez	v1, .Lslow_one
	andi	v0, s7, 0xff
	xori	v0, v0, 0xff
	bnez	v0, .Lprecompute
	lw	v1, 12(a0)
.Lslow_one:
	beq	a2, a3, .Lctr_finish
	lw	v0, 12(a0)
	wsbh	s3, s7
	move	s0, s4
	rotr	s3, s3, 16
	move	s1, s5
	xor	s3, s3, v0
	jalr	t9
	move	s2, s6
	ctr_store
	addiu	s7, s7, 1
	beqz	s7, .Lslow_carry
	addiu	a2, a2, 16
	b	.Lctr_dispatch
	addiu	a1, a1, 16
.Lslow_carry:
	addiu	a1, a1, 16
.Lctr_carry:
	ctr_carry s6, 8
	bnez	v0, .Lcarry_spill
	lw	v1, 4(a0)
	ctr_carry s5, 4, 1
	bnez	v0, .Lcarry_spill
	lw	v1, 0(a0)
	ctr_carry s4, 0, 1
.Lcarry_spill:
	sw	s4, OFF_I0(sp)
	sw	s5, OFF_I1(sp)
	b	.Lctr_dispatch
	sw	s6, OFF_I2(sp)

	/*
	 * i0-i2 are s4-s6, i3 is the whitened counter word 3. Y1-Y3 are
	 * round-1 columns 1-3. X0 is column 0 without T3[byte 15].
	 * Z0-Z3 are round-2 columns with the one lookup that depends on
	 * that byte left out. K, the key's byte 15, is bits 31:24 of that
	 * key word and is kept in s8. s4-s6 already match OFF_I0..I2:
	 * the prologue, .Lcarry_spill and .Lfast_wrap keep them.
	 */
.Lprecompute:
	wsbh	s0, s7
	rotr	s0, s0, 16
	xor	s0, s0, v1
	srl	s8, v1, 24
	lw	s1, 20(a0)
	tcol_rk	s2, s5, s6, s0, s4, s1
	lw	s1, 24(a0)
	tcol_rk	s3, s6, s0, s4, s5, s1
	lw	s1, 28(a0)
	tcol_rk	t5, s0, s4, s5, s6, s1
	lw	t8, 16(a0)
	tcol3	s1, s4, s5, s6, t8
	srl	$1, s2, 8
	ins	t1, $1, 2, 8
	srl	$1, s3, 16
	ins	t2, $1, 2, 8
	srl	$1, t5, 24
	ins	t3, $1, 2, 8
	lw	s4, 1024(t1)
	lw	v0, 2048(t2)
	lw	v1, 3072(t3)
	xor	s4, s4, v0
	lw	v0, 32(a0)
	xor	s4, s4, v1
	xor	s4, s4, v0
	ins	t0, s2, 2, 8
	srl	$1, s3, 8
	ins	t1, $1, 2, 8
	srl	$1, t5, 16
	ins	t2, $1, 2, 8
	lw	s5, 0(t0)
	lw	v0, 1024(t1)
	lw	v1, 2048(t2)
	xor	s5, s5, v0
	lw	v0, 36(a0)
	xor	s5, s5, v1
	xor	s5, s5, v0
	ins	t0, s3, 2, 8
	srl	$1, t5, 8
	ins	t1, $1, 2, 8
	srl	$1, s2, 24
	ins	t3, $1, 2, 8
	lw	s6, 0(t0)
	lw	v0, 1024(t1)
	lw	v1, 3072(t3)
	xor	s6, s6, v0
	lw	v0, 40(a0)
	xor	s6, s6, v1
	xor	s6, s6, v0
	ins	t0, t5, 2, 8
	srl	$1, s2, 16
	ins	t2, $1, 2, 8
	srl	$1, s3, 24
	ins	t3, $1, 2, 8
	lw	t8, 0(t0)
	lw	v0, 2048(t2)
	lw	v1, 3072(t3)
	xor	t8, t8, v0
	lw	v0, 44(a0)
	xor	t8, t8, v1
	lw	v1, OFF_FAST(sp)
	xor	t8, t8, v0
	sw	t8, OFF_Z3(sp)
	jr	v1
	move	a0, s1
.Lctr_fast256:
	ctr_fast aes_mips_e192
.Lctr_fast192:
	ctr_fast aes_mips_e128
.Lctr_fast128:
	ctr_fast aes_mips_e128_r2
#ifdef TOOLCHAIN_SUPPORTS_DSP
.Lctr_fast256d:
	ctr_fast aes_mips_e192d
.Lctr_fast192d:
	ctr_fast aes_mips_e128d
.Lctr_fast128d:
	ctr_fast aes_mips_e128d_r2
#endif
.Lfast_wrap:
	addiu	a1, a1, 16
	lw	a0, OFF_A0(sp)
	lw	s4, OFF_I0(sp)
	lw	s5, OFF_I1(sp)
	lw	s6, OFF_I2(sp)
	beqz	s7, .Lctr_carry
	nop
	bne	a2, a3, .Lctr_dispatch
	nop
.Lctr_finish:
	lw	a0, OFF_A0(sp)
	lw	s4, OFF_I0(sp)
	lw	s5, OFF_I1(sp)
	lw	s6, OFF_I2(sp)
	lw	s8, OFF_IV(sp)
	sw	$0, OFF_I0(sp)
	sw	$0, OFF_I1(sp)
	sw	$0, OFF_I2(sp)
	sw	$0, OFF_Z3(sp)
	lw	v0, 0(a0)
	lw	v1, 4(a0)
	lw	$1, 8(a0)
	xor	v0, v0, s4
	sw	v0, 0(s8)
	xor	v1, v1, s5
	sw	v1, 4(s8)
	xor	$1, $1, s6
	sw	$1, 8(s8)
	wsbh	v0, s7
	rotr	v0, v0, 16
	sw	v0, 12(s8)
.Lctr_out:
	restore_frame
END(aes_mips_ctr_crypt)
#endif

	.set	pop
