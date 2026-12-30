//! AArch64 `VBAR_EL1` 2048-Byte Aligned Exception Vector Table & Dispatchers
//!
//! Pure `#![no_std]` ARMv8-A exception entry/exit saving the full register context into
//! `arch::aarch64::cpu::TrapFrame` (288 bytes, 16-byte aligned):
//! - Offset   0..248: `x[0..31]`
//! - Offset 248..256: `sp_el0`
//! - Offset 256..264: `elr_el1`
//! - Offset 264..272: `spsr_el1`
//! - Offset 272..280: `esr_el1`
//! - Offset 280..288: `far_el1`
//!
//! Routes:
//! - Lower EL (AArch64 EL0) Synchronous `SVC #0` (`EC == 0x15`) -> `kernel_syscall_dispatch`
//! - Current/Lower EL IRQ -> `arm64_irq_dispatch` (GICv2/v3 ack + CNTV timer + PL011 + EOI)
//! - Unhandled / EL1 faults -> structured `kprintln!` diagnostic + safe halt

use super::cpu::{self, TrapFrame};
use super::gic;
use super::pl011;

/// Exact byte size of `TrapFrame`: 31 GPRs + 5 system registers = 36 * 8 = 288 bytes.
pub const TRAPFRAME_BYTES: usize = core::mem::size_of::<TrapFrame>();
const _: () = assert!(TRAPFRAME_BYTES == 288);

/// ARMv8-A Exception Syndrome Register (`ESR_EL1`) Exception Class for `SVC` from AArch64.
pub const ESR_EC_SVC_AARCH64: u64 = 0x15;

#[cfg(all(target_arch = "aarch64", not(kani)))]
core::arch::global_asm!(
    r#"
    .section .text.exceptions, "ax"
    .balign 2048
    .global abanto_arm64_vectors
abanto_arm64_vectors:
    // --- Current EL with SP_EL0 (slots 0..3) ---
    .balign 128
    mov x0, #0
    b .Labanto_arm64_sync_el1
    .balign 128
    mov x0, #1
    b .Labanto_arm64_irq_stub
    .balign 128
    mov x0, #2
    b .Labanto_arm64_unhandled
    .balign 128
    mov x0, #3
    b .Labanto_arm64_unhandled

    // --- Current EL with SP_ELx (slots 4..7) ---
    .balign 128
    mov x0, #4
    b .Labanto_arm64_sync_el1
    .balign 128
    mov x0, #5
    b .Labanto_arm64_irq_stub
    .balign 128
    mov x0, #6
    b .Labanto_arm64_unhandled
    .balign 128
    mov x0, #7
    b .Labanto_arm64_unhandled

    // --- Lower EL using AArch64 (slots 8..11: EL0 syscalls & IRQs) ---
    .balign 128
    b .Labanto_arm64_sync_el0
    .balign 128
    mov x0, #9
    b .Labanto_arm64_irq_stub
    .balign 128
    mov x0, #10
    b .Labanto_arm64_unhandled
    .balign 128
    mov x0, #11
    b .Labanto_arm64_unhandled

    // --- Lower EL using AArch32 (slots 12..15) ---
    .balign 128
    mov x0, #12
    b .Labanto_arm64_unhandled
    .balign 128
    mov x0, #13
    b .Labanto_arm64_unhandled
    .balign 128
    mov x0, #14
    b .Labanto_arm64_unhandled
    .balign 128
    mov x0, #15
    b .Labanto_arm64_unhandled

.macro SAVE_TRAPFRAME
    sub sp, sp, #288
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30,      [sp, #240]
    mrs x9,  sp_el0
    mrs x10, elr_el1
    mrs x11, spsr_el1
    mrs x12, esr_el1
    mrs x13, far_el1
    stp x9,  x10, [sp, #248]
    stp x11, x12, [sp, #264]
    str x13,      [sp, #280]
.endm

.macro RESTORE_TRAPFRAME
    ldp x9,  x10, [sp, #248]
    ldp x11, x12, [sp, #264]
    msr sp_el0,   x9
    msr elr_el1,  x10
    msr spsr_el1, x11
    ldp x28, x29, [sp, #224]
    ldr x30,      [sp, #240]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #288
    eret
.endm

.Labanto_arm64_sync_el0:
    SAVE_TRAPFRAME
    mov x0, sp
    bl arm64_sync_el0_dispatch
    RESTORE_TRAPFRAME

.Labanto_arm64_irq_stub:
    SAVE_TRAPFRAME
    mov x0, sp
    bl arm64_irq_dispatch
    RESTORE_TRAPFRAME

.Labanto_arm64_sync_el1:
    SAVE_TRAPFRAME
    mov x0, sp
    bl arm64_sync_el1_dispatch
    b .Labanto_arm64_halt

.Labanto_arm64_unhandled:
    SAVE_TRAPFRAME
    mov x0, sp
    bl arm64_unhandled_dispatch
.Labanto_arm64_halt:
    wfe
    b .Labanto_arm64_halt
"#
);

#[cfg(all(target_arch = "aarch64", not(kani)))]
extern "C" {
    static abanto_arm64_vectors: u8;
}

/// Installs the 2048-byte aligned `VBAR_EL1` exception vector table on the current core.
pub fn install_vectors() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        let base = core::ptr::addr_of!(abanto_arm64_vectors) as u64;
        debug_assert!((base & 0x7FF) == 0, "VBAR_EL1 must be 2048-byte aligned");
        cpu::write_vbar_el1(base);
    }
}

/// Dispatches synchronous EL0 exceptions (`svc #0` syscalls and EL0 faults).
#[no_mangle]
pub extern "C" fn arm64_sync_el0_dispatch(frame: &mut TrapFrame) {
    let ec = (frame.esr_el1 >> 26) & 0x3F;
    if ec == ESR_EC_SVC_AARCH64 {
        let _ = crate::proc::domain::kernel_syscall_dispatch(frame);
        return;
    }
    crate::kprintln!(
        "[ARM64 EL0 FAULT] ec={:#x} esr={:#x} far={:#x} elr={:#x} sp_el0={:#x}",
        ec,
        frame.esr_el1,
        frame.far_el1,
        frame.elr_el1,
        frame.sp_el0
    );
    cpu::halt_forever();
}

/// Dispatches GICv2/v3 IRQs (virtual timer PPI 27, PL011 RX UART, SGIs).
#[no_mangle]
pub extern "C" fn arm64_irq_dispatch(_frame: &mut TrapFrame) {
    let intid = gic::acknowledge_irq();
    // 1020..=1023 are spurious interrupt IDs in GICv2/GICv3.
    if intid >= 1020 {
        return;
    }

    match intid {
        gic::GIC_PPI_VIRTUAL_TIMER => {
            cpu::bump_timer_tick();
            gic::arm_generic_timer_ms(2);
            cpu::signal_irq_wake(cpu::IRQ_BIT_TIMER);
        }
        0..=15 => {
            // Software Generated Interrupt (IPI / TLB shootdown / doorbell wake)
            gic::process_local_tlb_shootdown();
            cpu::signal_irq_wake(cpu::IRQ_BIT_DOORBELL);
        }
        _ => {
            if intid != 0 && intid == gic::nvme_spi_intid() {
                gic::record_hw_irq(gic::IRQ_VEC_NVME);
                crate::hw::nvme::on_nvme_irq();
            } else if intid != 0 && intid == gic::nic_spi_intid() {
                gic::record_hw_irq(gic::IRQ_VEC_NIC);
                crate::hw::nic::on_nic_irq();
            } else {
                pl011::on_irq();
                cpu::signal_irq_wake(cpu::IRQ_BIT_INPUT);
            }
        }
    }

    gic::eoi(intid);
}

/// Diagnostics for unexpected EL1 synchronous exceptions (data/instruction abort, etc.).
#[no_mangle]
pub extern "C" fn arm64_sync_el1_dispatch(frame: &mut TrapFrame) {
    let ec = (frame.esr_el1 >> 26) & 0x3F;
    crate::kprintln!(
        "[ARM64 EL1 FAULT] ec={:#x} esr={:#x} far={:#x} elr={:#x} spsr={:#x}",
        ec,
        frame.esr_el1,
        frame.far_el1,
        frame.elr_el1,
        frame.spsr_el1
    );
    cpu::halt_forever();
}

/// Diagnostics for unhandled FIQ/SError/AArch32 vector slots.
#[no_mangle]
pub extern "C" fn arm64_unhandled_dispatch(frame: &mut TrapFrame) {
    crate::kprintln!(
        "[ARM64 UNHANDLED EXCEPTION] esr={:#x} far={:#x} elr={:#x} spsr={:#x}",
        frame.esr_el1,
        frame.far_el1,
        frame.elr_el1,
        frame.spsr_el1
    );
    cpu::halt_forever();
}
