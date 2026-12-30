//! Deterministic zero-heap `Abanto-UIR` -> native `aarch64` (ARM64) AOT emitter.
//!
//! Emits AAPCS64 function:
//! `extern "C" fn(ctx: u64, mem_base: *mut u8, mem_len: u64, api: *const AbantoBridgeApi,
//!                api_trampoline: UirApiTrampolineFn, sys_trampoline: UirSysTrampolineFn) -> u64`
//!
//! Register reservation inside emitted body:
//! - `x19`: `mem_base` (sandbox linear memory base)
//! - `x20`: `mem_len`  (sandbox linear memory size in bytes)
//! - `x21`: `api`      (`*const AbantoBridgeApi`)
//! - `x22`: `api_trampoline`
//! - `x23`: `sys_trampoline`
//! - `[x29, #64..#192]`: virtual register bank `r0..=r15` (16 x 8B)

use crate::emit_x86_64::EmitError;
use crate::uir::UirModule;
use abanto_abi::bridge::{UirOp, UIR_MAX_REGS};

struct A64Buf<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> A64Buf<'a> {
    #[inline]
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    #[inline]
    fn emit32(&mut self, insn: u32) -> Result<(), EmitError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or(EmitError::CodeBufferTooSmall)?;
        if end > self.out.len() {
            return Err(EmitError::CodeBufferTooSmall);
        }
        self.out[self.pos..end].copy_from_slice(&insn.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn patch32(&mut self, off: usize, insn: u32) {
        self.out[off..off + 4].copy_from_slice(&insn.to_le_bytes());
    }
}

#[inline]
fn reg_slot_imm12(vreg: u8) -> u32 {
    // Byte offset from x29 is 64 + vreg*8; scaled imm12 for 64-bit ldr/str is /8
    (8 + vreg as u32) & 0xFFF
}

#[inline]
fn ldr_x(rd: u32, rn: u32, scaled_off: u32) -> u32 {
    0xF940_0000 | ((scaled_off & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}

#[inline]
fn str_x(rt: u32, rn: u32, scaled_off: u32) -> u32 {
    0xF900_0000 | ((scaled_off & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)
}

#[inline]
fn mov_reg(rd: u32, rm: u32) -> u32 {
    // orr xd, xzr, xm
    0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31)
}

#[inline]
fn emit_mov_imm64(b: &mut A64Buf<'_>, rd: u32, val: u64) -> Result<(), EmitError> {
    // movz xd, #imm16, lsl #0
    let w0 = (val & 0xFFFF) as u32;
    b.emit32(0xD280_0000 | (w0 << 5) | (rd & 31))?;
    for shift in 1u32..4 {
        let wk = ((val >> (shift * 16)) & 0xFFFF) as u32;
        if wk != 0 {
            // movk xd, #imm16, lsl #(shift*16)
            b.emit32(0xF280_0000 | (shift << 21) | (wk << 5) | (rd & 31))?;
        }
    }
    Ok(())
}

#[inline]
fn encode_b(from_off: usize, to_off: usize) -> u32 {
    let diff = ((to_off as isize) - (from_off as isize)) >> 2;
    0x1400_0000 | ((diff as u32) & 0x03FF_FFFF)
}

#[inline]
fn encode_cbz(rt: u32, from_off: usize, to_off: usize) -> u32 {
    let diff = ((to_off as isize) - (from_off as isize)) >> 2;
    0xB400_0000 | (((diff as u32) & 0x0007_FFFF) << 5) | (rt & 31)
}

#[inline]
fn encode_cbnz(rt: u32, from_off: usize, to_off: usize) -> u32 {
    let diff = ((to_off as isize) - (from_off as isize)) >> 2;
    0xB500_0000 | (((diff as u32) & 0x0007_FFFF) << 5) | (rt & 31)
}

#[inline]
fn encode_b_hi(from_off: usize, to_off: usize) -> u32 {
    // B.HI (cond = 0b1000)
    let diff = ((to_off as isize) - (from_off as isize)) >> 2;
    0x5400_0008 | (((diff as u32) & 0x0007_FFFF) << 5)
}

#[inline]
fn push_fixup(list: &mut [usize], count: &mut usize, pos: usize) -> Result<(), EmitError> {
    if *count >= list.len() {
        return Err(EmitError::FixupOverflow);
    }
    list[*count] = pos;
    *count += 1;
    Ok(())
}

#[inline]
fn emit_bounds_check(
    b: &mut A64Buf<'_>,
    width: u32,
    fault_fixups: &mut [usize; 128],
    nfault: &mut usize,
) -> Result<(), EmitError> {
    // x9 holds requested offset; verify x9 + width <= x20 (mem_len)
    // adds x11, x9, #width
    b.emit32(0xB100_0000 | ((width & 0xFFF) << 10) | (9 << 5) | 11)?;
    // b.cs fault_oob (cond = 0b0010)
    push_fixup(fault_fixups, nfault, b.pos)?;
    b.emit32(0x5400_0002)?;
    // cmp x11, x20 (subs xzr, x11, x20)
    b.emit32(0xEB14_017F)?;
    // b.hi fault_oob
    push_fixup(fault_fixups, nfault, b.pos)?;
    b.emit32(0x5400_0008)?;
    // add x9, x9, x19 (convert checked offset to pointer)
    b.emit32(0x8B13_0129)?;
    Ok(())
}

/// Emits verified `Abanto-UIR` bytecode into `code_out` as native `aarch64` machine code.
/// Returns the exact number of emitted bytes.
pub fn emit_aarch64(
    module: &UirModule<'_>,
    code_out: &mut [u8],
    insn_offsets: &mut [u32],
) -> Result<usize, EmitError> {
    let count = module.insn_count();
    if insn_offsets.len() < count {
        return Err(EmitError::OffsetTableTooSmall);
    }

    let mut b = A64Buf::new(code_out);

    // Prologue: allocate 192-byte frame (x29/x30 + x19..x24 + 128B virtual reg bank)
    // stp x29, x30, [sp, #-192]!
    b.emit32(0xA9B4_7BFD)?;
    // mov x29, sp  (add x29, sp, #0)
    b.emit32(0x9100_03FD)?;
    // stp x19, x20, [x29, #16]
    b.emit32(0xA901_53B3)?;
    // stp x21, x22, [x29, #32]
    b.emit32(0xA902_5BB5)?;
    // stp x23, x24, [x29, #48]
    b.emit32(0xA903_63B7)?;

    // Save runtime context into callee-saved regs
    b.emit32(mov_reg(19, 1))?; // x19 = mem_base
    b.emit32(mov_reg(20, 2))?; // x20 = mem_len
    b.emit32(mov_reg(21, 3))?; // x21 = api
    b.emit32(mov_reg(22, 4))?; // x22 = api_trampoline
    b.emit32(mov_reg(23, 5))?; // x23 = sys_trampoline

    // Zero virtual register bank r0..=r15, then seed r0 = ctx (x0)
    for r in 0..UIR_MAX_REGS as u8 {
        b.emit32(str_x(31, 29, reg_slot_imm12(r)))?;
    }
    b.emit32(str_x(0, 29, reg_slot_imm12(0)))?;

    let mut j_fixups: [(usize, usize, u8, u8); 256] = [(0, 0, 0, 0); 256];
    let mut nj: usize = 0;
    let mut fault_fixups: [usize; 128] = [0; 128];
    let mut nfault: usize = 0;
    let mut ret_fixups: [usize; 128] = [0; 128];
    let mut nret: usize = 0;

    if module.header.entry_insn > 0 {
        j_fixups[nj] = (b.pos, module.header.entry_insn as usize, 0, 0);
        nj += 1;
        b.emit32(0x1400_0000)?;
    }

    for idx in 0..count {
        insn_offsets[idx] = b.pos as u32;
        let insn = module.insn_at(idx).ok_or(EmitError::InvalidInsn(idx))?;
        let op = UirOp::from_u8(insn.op).ok_or(EmitError::InvalidInsn(idx))?;

        match op {
            UirOp::Nop => b.emit32(0xD503_201F)?,
            UirOp::MovImm => {
                emit_mov_imm64(&mut b, 9, insn.imm)?;
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Mov => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Add => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0x8B0A_0129)?; // add x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Sub => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0xCB0A_0129)?; // sub x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Mul => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0x9B0A_7D29)?; // mul x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::And => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0x8A0A_0129)?; // and x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Or => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0xAA0A_0129)?; // orr x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Xor => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0xCA0A_0129)?; // eor x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Shl => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0x9ACA_2129)?; // lslv x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Shr => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0x9ACA_2529)?; // lsrv x9, x9, x10
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Cmp => {
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(0xEB0A_013F)?; // cmp x9, x10
                // cset x11, hi (gt => 1)
                b.emit32(0x9A9F_97EB)?;
                // movn x12, #0 (-1)
                b.emit32(0x9280_000C)?;
                // csel x9, x12, x11, lo (lt => -1, else gt?1:0)
                b.emit32(0x9A8B_3189)?;
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Load64 | UirOp::Load32 | UirOp::Load8 => {
                let width = match op {
                    UirOp::Load64 => 8,
                    UirOp::Load32 => 4,
                    _ => 1,
                };
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                emit_mov_imm64(&mut b, 10, insn.imm)?;
                b.emit32(0x8B0A_0129)?; // add x9, x9, x10
                emit_bounds_check(&mut b, width, &mut fault_fixups, &mut nfault)?;
                match op {
                    UirOp::Load64 => b.emit32(0xF940_0129)?, // ldr x9, [x9]
                    UirOp::Load32 => b.emit32(0xB940_0129)?, // ldr w9, [x9]
                    _ => b.emit32(0x3940_0129)?,             // ldrb w9, [x9]
                }
                b.emit32(str_x(9, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Store64 | UirOp::Store32 | UirOp::Store8 => {
                let width = match op {
                    UirOp::Store64 => 8,
                    UirOp::Store32 => 4,
                    _ => 1,
                };
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.dst)))?;
                emit_mov_imm64(&mut b, 10, insn.imm)?;
                b.emit32(0x8B0A_0129)?; // add x9, x9, x10
                emit_bounds_check(&mut b, width, &mut fault_fixups, &mut nfault)?;
                b.emit32(ldr_x(10, 29, reg_slot_imm12(insn.src1)))?;
                match op {
                    UirOp::Store64 => b.emit32(0xF900_012A)?, // str x10, [x9]
                    UirOp::Store32 => b.emit32(0xB900_012A)?, // str w10, [x9]
                    _ => b.emit32(0x3900_012A)?,              // strb w10, [x9]
                }
            }
            UirOp::Jmp => {
                if nj >= j_fixups.len() {
                    return Err(EmitError::FixupOverflow);
                }
                j_fixups[nj] = (b.pos, insn.imm as usize, 0, 0);
                nj += 1;
                b.emit32(0x1400_0000)?;
            }
            UirOp::Jz => {
                if nj >= j_fixups.len() {
                    return Err(EmitError::FixupOverflow);
                }
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                j_fixups[nj] = (b.pos, insn.imm as usize, 1, 9);
                nj += 1;
                b.emit32(0xB400_0009)?;
            }
            UirOp::Jnz => {
                if nj >= j_fixups.len() {
                    return Err(EmitError::FixupOverflow);
                }
                b.emit32(ldr_x(9, 29, reg_slot_imm12(insn.src1)))?;
                j_fixups[nj] = (b.pos, insn.imm as usize, 2, 9);
                nj += 1;
                b.emit32(0xB500_0009)?;
            }
            UirOp::CallApi => {
                emit_mov_imm64(&mut b, 0, insn.flags as u64)?;
                b.emit32(ldr_x(1, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(2, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(mov_reg(3, 21))?;
                b.emit32(0xD63F_02C0)?; // blr x22 (api_trampoline)
                b.emit32(str_x(0, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Syscall => {
                emit_mov_imm64(&mut b, 0, insn.imm)?;
                b.emit32(ldr_x(1, 29, reg_slot_imm12(insn.src1)))?;
                b.emit32(ldr_x(2, 29, reg_slot_imm12(insn.src2)))?;
                b.emit32(mov_reg(3, 21))?;
                b.emit32(0xD63F_02E0)?; // blr x23 (sys_trampoline)
                b.emit32(str_x(0, 29, reg_slot_imm12(insn.dst)))?;
            }
            UirOp::Ret => {
                b.emit32(ldr_x(0, 29, reg_slot_imm12(insn.src1)))?;
                push_fixup(&mut ret_fixups, &mut nret, b.pos)?;
                b.emit32(0x1400_0000)?;
            }
        }
    }

    // Safe OOB fault landing pad -> return -12
    let fault_off = b.pos;
    emit_mov_imm64(&mut b, 0, (-12i64) as u64)?;

    let epilogue_off = b.pos;
    b.emit32(0xA943_63B7)?; // ldp x23, x24, [x29, #48]
    b.emit32(0xA942_5BB5)?; // ldp x21, x22, [x29, #32]
    b.emit32(0xA941_53B3)?; // ldp x19, x20, [x29, #16]
    b.emit32(0xA8CC_7BFD)?; // ldp x29, x30, [sp], #192
    b.emit32(0xD65F_03C0)?; // ret

    // Patch branches, OOB fault jumps, and epilogue jumps
    for i in 0..nj {
        let (patch_pos, target_insn, kind, rt) = j_fixups[i];
        let target_off = insn_offsets[target_insn] as usize;
        let enc = match kind {
            0 => encode_b(patch_pos, target_off),
            1 => encode_cbz(rt as u32, patch_pos, target_off),
            _ => encode_cbnz(rt as u32, patch_pos, target_off),
        };
        b.patch32(patch_pos, enc);
    }
    for i in 0..nfault {
        let patch_pos = fault_fixups[i];
        // First fixup in pair is b.cs (cond=2), second is b.hi (cond=8)
        let enc = if (i & 1) == 0 {
            let diff = ((fault_off as isize) - (patch_pos as isize)) >> 2;
            0x5400_0002 | (((diff as u32) & 0x0007_FFFF) << 5)
        } else {
            encode_b_hi(patch_pos, fault_off)
        };
        b.patch32(patch_pos, enc);
    }
    for i in 0..nret {
        let patch_pos = ret_fixups[i];
        b.patch32(patch_pos, encode_b(patch_pos, epilogue_off));
    }

    Ok(b.pos)
}
