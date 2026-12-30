//! Deterministic zero-heap `Abanto-UIR` -> native `x86_64` AOT emitter.
//!
//! Emits SysV ABI function:
//! `extern "C" fn(ctx: u64, mem_base: *mut u8, mem_len: u64, api: *const AbantoBridgeApi,
//!                api_trampoline: UirApiTrampolineFn, sys_trampoline: UirSysTrampolineFn) -> u64`
//!
//! Register reservation inside emitted body:
//! - `r12`: `mem_base` (sandbox linear memory base)
//! - `r13`: `mem_len`  (sandbox linear memory size in bytes)
//! - `r14`: `api`      (`*const AbantoBridgeApi`)
//! - `r15`: `api_trampoline`
//! - `[rbp - 136]`: `sys_trampoline`
//! - `[rbp - 128 .. rbp]`: virtual register bank `r0..=r15` (16 x 8B)

use crate::uir::UirModule;
use abanto_abi::bridge::{UirOp, UIR_MAX_REGS};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EmitError {
    CodeBufferTooSmall,
    OffsetTableTooSmall,
    FixupOverflow,
    InvalidInsn(usize),
}

struct Buf<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> Buf<'a> {
    #[inline]
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    #[inline]
    fn emit(&mut self, bytes: &[u8]) -> Result<(), EmitError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(EmitError::CodeBufferTooSmall)?;
        if end > self.out.len() {
            return Err(EmitError::CodeBufferTooSmall);
        }
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn emit_u8(&mut self, b: u8) -> Result<(), EmitError> {
        self.emit(&[b])
    }

    #[inline]
    fn emit_i32(&mut self, v: i32) -> Result<(), EmitError> {
        self.emit(&v.to_le_bytes())
    }

    #[inline]
    fn emit_u64(&mut self, v: u64) -> Result<(), EmitError> {
        self.emit(&v.to_le_bytes())
    }

    #[inline]
    fn patch_i32(&mut self, off: usize, v: i32) {
        self.out[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
fn reg_disp(reg: u8) -> i8 {
    -128i8 + ((reg as i8) * 8)
}

#[inline]
fn load_rax(b: &mut Buf<'_>, reg: u8) -> Result<(), EmitError> {
    b.emit(&[0x48, 0x8B, 0x45, reg_disp(reg) as u8]) // mov rax, [rbp + disp]
}

#[inline]
fn load_rcx(b: &mut Buf<'_>, reg: u8) -> Result<(), EmitError> {
    b.emit(&[0x48, 0x8B, 0x4D, reg_disp(reg) as u8]) // mov rcx, [rbp + disp]
}

#[inline]
fn store_rax(b: &mut Buf<'_>, reg: u8) -> Result<(), EmitError> {
    b.emit(&[0x48, 0x89, 0x45, reg_disp(reg) as u8]) // mov [rbp + disp], rax
}

#[inline]
fn emit_bounds_check(b: &mut Buf<'_>, width: u64, fault_fixups: &mut [usize; 128], nfault: &mut usize) -> Result<(), EmitError> {
    // rdi = effective offset (computed before call); verify rdi + width <= r13 without overflow
    b.emit(&[0x48, 0x89, 0xFA])?; // mov rdx, rdi
    b.emit(&[0x48, 0x81, 0xC2])?; // add rdx, imm32
    b.emit_i32(width as i32)?;
    // jc fault_oob
    b.emit(&[0x0F, 0x82])?;
    push_fixup(fault_fixups, nfault, b.pos)?;
    b.emit_i32(0)?;
    // cmp rdx, r13
    b.emit(&[0x4C, 0x39, 0xEA])?;
    // ja fault_oob
    b.emit(&[0x0F, 0x87])?;
    push_fixup(fault_fixups, nfault, b.pos)?;
    b.emit_i32(0)?;
    // add rdi, r12 (convert checked offset to sandbox pointer)
    b.emit(&[0x4C, 0x01, 0xE7])?;
    Ok(())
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

/// Emits verified `Abanto-UIR` bytecode into `code_out` as native `x86_64` machine code.
/// Returns the exact number of emitted bytes.
pub fn emit_x86_64(
    module: &UirModule<'_>,
    code_out: &mut [u8],
    insn_offsets: &mut [u32],
) -> Result<usize, EmitError> {
    let count = module.insn_count();
    if insn_offsets.len() < count {
        return Err(EmitError::OffsetTableTooSmall);
    }

    let mut b = Buf::new(code_out);

    // Prologue: save callee-saved regs + 160-byte frame (128B regs + 8B sys_tramp + align)
    b.emit(&[0x55])?; // push rbp
    b.emit(&[0x48, 0x89, 0xE5])?; // mov rbp, rsp
    b.emit(&[0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57])?; // push r12..r15
    b.emit(&[0x48, 0x81, 0xEC])?; // sub rsp, 160
    b.emit_i32(160)?;

    // Save runtime context registers
    b.emit(&[0x49, 0x89, 0xF4])?; // mov r12, rsi (mem_base)
    b.emit(&[0x49, 0x89, 0xD5])?; // mov r13, rdx (mem_len)
    b.emit(&[0x49, 0x89, 0xCE])?; // mov r14, rcx (api)
    b.emit(&[0x4D, 0x89, 0xC7])?; // mov r15, r8  (api_trampoline)
    b.emit(&[0x4C, 0x89, 0x8D])?; // mov [rbp - 136], r9 (sys_trampoline)
    b.emit_i32(-136)?;

    // Zero virtual register file r0..=r15, then seed r0 = ctx (rdi)
    b.emit(&[0x31, 0xC0])?; // xor eax, eax
    for r in 0..UIR_MAX_REGS as u8 {
        store_rax(&mut b, r)?;
    }
    b.emit(&[0x48, 0x89, 0x7D, reg_disp(0) as u8])?; // mov [rbp - 128], rdi

    // Jump straight to entry_insn if non-zero
    let mut j_fixups: [(usize, usize); 256] = [(0, 0); 256];
    let mut nj: usize = 0;
    let mut fault_fixups: [usize; 128] = [0; 128];
    let mut nfault: usize = 0;
    let mut ret_fixups: [usize; 128] = [0; 128];
    let mut nret: usize = 0;

    if module.header.entry_insn > 0 {
        b.emit_u8(0xE9)?; // jmp rel32
        j_fixups[nj] = (b.pos, module.header.entry_insn as usize);
        nj += 1;
        b.emit_i32(0)?;
    }

    for idx in 0..count {
        insn_offsets[idx] = b.pos as u32;
        let insn = module.insn_at(idx).ok_or(EmitError::InvalidInsn(idx))?;
        let op = UirOp::from_u8(insn.op).ok_or(EmitError::InvalidInsn(idx))?;

        match op {
            UirOp::Nop => b.emit_u8(0x90)?,
            UirOp::MovImm => {
                b.emit(&[0x48, 0xB8])?; // movabs rax, imm64
                b.emit_u64(insn.imm)?;
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Mov => {
                load_rax(&mut b, insn.src1)?;
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Add => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x01, 0xC8])?; // add rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Sub => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x29, 0xC8])?; // sub rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Mul => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x0F, 0xAF, 0xC1])?; // imul rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::And => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x21, 0xC8])?; // and rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Or => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x09, 0xC8])?; // or rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Xor => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x31, 0xC8])?; // xor rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Shl => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0xD3, 0xE0])?; // shl rax, cl
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Shr => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0xD3, 0xE8])?; // shr rax, cl
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Cmp => {
                load_rax(&mut b, insn.src1)?;
                load_rcx(&mut b, insn.src2)?;
                b.emit(&[0x48, 0x39, 0xC8])?; // cmp rax, rcx
                // Materialize unsigned ordering result: 0 if eq, -1 if lt, 1 if gt
                b.emit(&[0x48, 0x31, 0xC0])?; // xor rax, rax
                b.emit(&[0x0F, 0x97, 0xC0])?; // seta al
                b.emit(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF])?; // mov rcx, -1
                b.emit(&[0x48, 0x0F, 0x42, 0xC1])?; // cmovb rax, rcx
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Load64 | UirOp::Load32 | UirOp::Load8 => {
                let width = match op {
                    UirOp::Load64 => 8,
                    UirOp::Load32 => 4,
                    _ => 1,
                };
                load_rax(&mut b, insn.src1)?;
                b.emit(&[0x48, 0xB9])?; // movabs rcx, imm64
                b.emit_u64(insn.imm)?;
                b.emit(&[0x48, 0x01, 0xC8])?; // add rax, rcx
                b.emit(&[0x48, 0x89, 0xC7])?; // mov rdi, rax
                emit_bounds_check(&mut b, width, &mut fault_fixups, &mut nfault)?;
                match op {
                    UirOp::Load64 => b.emit(&[0x48, 0x8B, 0x07])?, // mov rax, [rdi]
                    UirOp::Load32 => b.emit(&[0x8B, 0x07])?,       // mov eax, [rdi]
                    _ => b.emit(&[0x48, 0x0F, 0xB6, 0x07])?,       // movzx rax, byte [rdi]
                }
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Store64 | UirOp::Store32 | UirOp::Store8 => {
                let width = match op {
                    UirOp::Store64 => 8,
                    UirOp::Store32 => 4,
                    _ => 1,
                };
                load_rax(&mut b, insn.dst)?;
                b.emit(&[0x48, 0xB9])?; // movabs rcx, imm64
                b.emit_u64(insn.imm)?;
                b.emit(&[0x48, 0x01, 0xC8])?; // add rax, rcx
                b.emit(&[0x48, 0x89, 0xC7])?; // mov rdi, rax
                emit_bounds_check(&mut b, width, &mut fault_fixups, &mut nfault)?;
                load_rax(&mut b, insn.src1)?;
                match op {
                    UirOp::Store64 => b.emit(&[0x48, 0x89, 0x07])?, // mov [rdi], rax
                    UirOp::Store32 => b.emit(&[0x89, 0x07])?,       // mov [rdi], eax
                    _ => b.emit(&[0x88, 0x07])?,                    // mov [rdi], al
                }
            }
            UirOp::Jmp => {
                if nj >= j_fixups.len() {
                    return Err(EmitError::FixupOverflow);
                }
                b.emit_u8(0xE9)?; // jmp rel32
                j_fixups[nj] = (b.pos, insn.imm as usize);
                nj += 1;
                b.emit_i32(0)?;
            }
            UirOp::Jz => {
                if nj >= j_fixups.len() {
                    return Err(EmitError::FixupOverflow);
                }
                load_rax(&mut b, insn.src1)?;
                b.emit(&[0x48, 0x85, 0xC0])?; // test rax, rax
                b.emit(&[0x0F, 0x84])?; // je rel32
                j_fixups[nj] = (b.pos, insn.imm as usize);
                nj += 1;
                b.emit_i32(0)?;
            }
            UirOp::Jnz => {
                if nj >= j_fixups.len() {
                    return Err(EmitError::FixupOverflow);
                }
                load_rax(&mut b, insn.src1)?;
                b.emit(&[0x48, 0x85, 0xC0])?; // test rax, rax
                b.emit(&[0x0F, 0x85])?; // jne rel32
                j_fixups[nj] = (b.pos, insn.imm as usize);
                nj += 1;
                b.emit_i32(0)?;
            }
            UirOp::CallApi => {
                // api_trampoline(api_id=rdi, arg0=rsi, arg1=rdx, api=rcx) -> rax
                b.emit(&[0xBF])?; // mov edi, imm32
                b.emit_i32(insn.flags as i32)?;
                b.emit(&[0x48, 0x8B, 0x75, reg_disp(insn.src1) as u8])?; // mov rsi, [rbp+src1]
                b.emit(&[0x48, 0x8B, 0x55, reg_disp(insn.src2) as u8])?; // mov rdx, [rbp+src2]
                b.emit(&[0x4C, 0x89, 0xF1])?; // mov rcx, r14 (api)
                b.emit(&[0x41, 0xFF, 0xD7])?; // call r15
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Syscall => {
                // sys_trampoline(num=rdi, arg0=rsi, arg1=rdx, api=rcx) -> rax
                b.emit(&[0x48, 0xBF])?; // movabs rdi, imm64
                b.emit_u64(insn.imm)?;
                b.emit(&[0x48, 0x8B, 0x75, reg_disp(insn.src1) as u8])?; // mov rsi, [rbp+src1]
                b.emit(&[0x48, 0x8B, 0x55, reg_disp(insn.src2) as u8])?; // mov rdx, [rbp+src2]
                b.emit(&[0x4C, 0x89, 0xF1])?; // mov rcx, r14 (api)
                b.emit(&[0x48, 0x8B, 0x85])?; // mov rax, [rbp - 136]
                b.emit_i32(-136)?;
                b.emit(&[0xFF, 0xD0])?; // call rax
                store_rax(&mut b, insn.dst)?;
            }
            UirOp::Ret => {
                load_rax(&mut b, insn.src1)?;
                b.emit_u8(0xE9)?; // jmp epilogue
                push_fixup(&mut ret_fixups, &mut nret, b.pos)?;
                b.emit_i32(0)?;
            }
        }
    }

    // Safe OOB fault landing pad -> return 0xFFFF_FFFF_FFFF_FFF4 (-12)
    let fault_off = b.pos;
    b.emit(&[0x48, 0xC7, 0xC0])?; // mov rax, -12
    b.emit_i32(-12)?;

    let epilogue_off = b.pos;
    b.emit(&[0x48, 0x81, 0xC4])?; // add rsp, 160
    b.emit_i32(160)?;
    b.emit(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C])?; // pop r15..r12
    b.emit(&[0x5D, 0xC3])?; // pop rbp; ret

    // Patch jump targets, fault landing pads, and return epilogue jumps
    for i in 0..nj {
        let (patch_pos, target_insn) = j_fixups[i];
        let target_off = insn_offsets[target_insn] as isize;
        let rel = (target_off - (patch_pos as isize + 4)) as i32;
        b.patch_i32(patch_pos, rel);
    }
    for i in 0..nfault {
        let patch_pos = fault_fixups[i];
        let rel = (fault_off as isize - (patch_pos as isize + 4)) as i32;
        b.patch_i32(patch_pos, rel);
    }
    for i in 0..nret {
        let patch_pos = ret_fixups[i];
        let rel = (epilogue_off as isize - (patch_pos as isize + 4)) as i32;
        b.patch_i32(patch_pos, rel);
    }

    Ok(b.pos)
}
