//! `O(N)` linear-time static bounds, register, jump, and capability verifier for `Abanto-UIR`.
//!
//! Runs strictly before any native code emission so malformed or untrusted universal
//! modules cannot emit out-of-bounds memory accesses, invalid register encodings,
//! wild branch targets, or unauthorized API/syscall invocations.

use crate::uir::UirModule;
use abanto_abi::bridge::{
    UirOp, BRIDGE_API_DMA_ALLOC, BRIDGE_API_DMA_MAP, BRIDGE_API_GRANT_SHARE,
    BRIDGE_API_IRQ_SUBSCRIBE, BRIDGE_API_MMIO_READ32, BRIDGE_API_MMIO_READ64,
    BRIDGE_API_MMIO_WRITE32, BRIDGE_API_MMIO_WRITE64, BRIDGE_API_PORT_READ, BRIDGE_API_PORT_WRITE,
    BRIDGE_API_SPIN_PAUSE, BRIDGE_API_SYSCALL_INVOKE, BRIDGE_API_TIMER_TICKS, UIR_CAP_DMA,
    UIR_CAP_GRANT, UIR_CAP_IO_PROXY, UIR_CAP_IRQ, UIR_CAP_MMIO, UIR_CAP_SYSCALL, UIR_MAX_REGS,
};
use abanto_abi::syscall::SyscallNumber;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifyError {
    InvalidOpcode(usize, u8),
    InvalidRegister(usize, u8),
    InvalidJumpTarget(usize, u64),
    MemOffsetOutOfBounds(usize, u64),
    UnauthorizedSyscall(usize, u64),
    UnauthorizedApi(usize, u16),
    UnknownApi(usize, u16),
    MissingReturn,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VerifyReport {
    pub insn_count: usize,
    pub mem_op_count: usize,
    pub branch_count: usize,
    pub api_call_count: usize,
    pub syscall_count: usize,
    pub return_count: usize,
}

/// Statically verifies an [`UirModule`] in a single `O(N)` linear pass.
pub fn verify_uir(module: &UirModule<'_>) -> Result<VerifyReport, VerifyError> {
    let count = module.insn_count();
    let caps = module.header.cap_flags;
    let mem_bytes = module.header.mem_bytes;

    let mut report = VerifyReport {
        insn_count: count,
        mem_op_count: 0,
        branch_count: 0,
        api_call_count: 0,
        syscall_count: 0,
        return_count: 0,
    };

    for idx in 0..count {
        let Some(insn) = module.insn_at(idx) else {
            return Err(VerifyError::InvalidOpcode(idx, 0xFF));
        };
        let Some(op) = UirOp::from_u8(insn.op) else {
            return Err(VerifyError::InvalidOpcode(idx, insn.op));
        };

        // Validate every referenced virtual register index against `0..UIR_MAX_REGS`.
        let max_r = UIR_MAX_REGS as u8;
        if insn.dst >= max_r {
            return Err(VerifyError::InvalidRegister(idx, insn.dst));
        }
        if insn.src1 >= max_r {
            return Err(VerifyError::InvalidRegister(idx, insn.src1));
        }
        if insn.src2 >= max_r {
            return Err(VerifyError::InvalidRegister(idx, insn.src2));
        }

        match op {
            UirOp::Load64 | UirOp::Store64 => {
                check_mem_imm(idx, insn.imm, 8, mem_bytes)?;
                report.mem_op_count += 1;
            }
            UirOp::Load32 | UirOp::Store32 => {
                check_mem_imm(idx, insn.imm, 4, mem_bytes)?;
                report.mem_op_count += 1;
            }
            UirOp::Load8 | UirOp::Store8 => {
                check_mem_imm(idx, insn.imm, 1, mem_bytes)?;
                report.mem_op_count += 1;
            }
            UirOp::Jmp | UirOp::Jz | UirOp::Jnz => {
                if insn.imm >= count as u64 {
                    return Err(VerifyError::InvalidJumpTarget(idx, insn.imm));
                }
                report.branch_count += 1;
            }
            UirOp::CallApi => {
                let required = match insn.flags {
                    BRIDGE_API_SYSCALL_INVOKE => UIR_CAP_SYSCALL,
                    BRIDGE_API_MMIO_READ32
                    | BRIDGE_API_MMIO_WRITE32
                    | BRIDGE_API_MMIO_READ64
                    | BRIDGE_API_MMIO_WRITE64 => UIR_CAP_MMIO,
                    BRIDGE_API_DMA_ALLOC | BRIDGE_API_DMA_MAP => UIR_CAP_DMA,
                    BRIDGE_API_IRQ_SUBSCRIBE => UIR_CAP_IRQ,
                    BRIDGE_API_GRANT_SHARE => UIR_CAP_GRANT,
                    BRIDGE_API_PORT_READ | BRIDGE_API_PORT_WRITE => UIR_CAP_IO_PROXY,
                    BRIDGE_API_TIMER_TICKS | BRIDGE_API_SPIN_PAUSE => 0,
                    other => return Err(VerifyError::UnknownApi(idx, other)),
                };
                if (caps & required) != required {
                    return Err(VerifyError::UnauthorizedApi(idx, insn.flags));
                }
                report.api_call_count += 1;
            }
            UirOp::Syscall => {
                if (caps & UIR_CAP_SYSCALL) == 0 {
                    return Err(VerifyError::UnauthorizedSyscall(idx, insn.imm));
                }
                if SyscallNumber::from_u64(insn.imm).is_none() {
                    return Err(VerifyError::UnauthorizedSyscall(idx, insn.imm));
                }
                report.syscall_count += 1;
            }
            UirOp::Ret => {
                report.return_count += 1;
            }
            UirOp::Nop
            | UirOp::MovImm
            | UirOp::Mov
            | UirOp::Add
            | UirOp::Sub
            | UirOp::Mul
            | UirOp::And
            | UirOp::Or
            | UirOp::Xor
            | UirOp::Shl
            | UirOp::Shr
            | UirOp::Cmp => {}
        }
    }

    if report.return_count == 0 {
        return Err(VerifyError::MissingReturn);
    }
    Ok(report)
}

#[inline]
fn check_mem_imm(idx: usize, imm: u64, width: u64, mem_bytes: u64) -> Result<(), VerifyError> {
    let Some(end) = imm.checked_add(width) else {
        return Err(VerifyError::MemOffsetOutOfBounds(idx, imm));
    };
    if end > mem_bytes {
        return Err(VerifyError::MemOffsetOutOfBounds(idx, imm));
    }
    Ok(())
}
