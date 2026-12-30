//! AArch64 CPU Core Control, Exception TrapFrame (`VBAR_EL1` / `ERET`), and `CNTVCT_EL0` Timer

use core::sync::atomic::{AtomicU64, Ordering};

pub const IRQ_BIT_TIMER: u64 = 1 << 0;
pub const IRQ_BIT_IO: u64 = 1 << 1;
pub const IRQ_BIT_NET: u64 = 1 << 2;
pub const IRQ_BIT_INPUT: u64 = 1 << 3;
pub const IRQ_BIT_DOORBELL: u64 = 1 << 4;

static IRQ_PENDING_MASK: AtomicU64 = AtomicU64::new(0);
static TIMER_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);

/// Saved EL0/EL1 register state matching the AArch64 exception entry/exit frame.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub esr_el1: u64,
    pub far_el1: u64,
}

impl TrapFrame {
    pub const ZERO: Self = Self {
        x: [0; 31],
        sp_el0: 0,
        elr_el1: 0,
        spsr_el1: 0,
        esr_el1: 0,
        far_el1: 0,
    };
}

/// Minimal placeholder FPU/NEON save area matching x86_64 `XSaveArea` interface for shared code.
#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct XSaveArea {
    pub v: [[u64; 2]; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl XSaveArea {
    pub const ZERO: Self = Self {
        v: [[0; 2]; 32],
        fpcr: 0,
        fpsr: 0,
    };

    #[inline(always)]
    pub fn init_default(&mut self) {
        self.fpcr = 0;
        self.fpsr = 0;
    }
}

#[inline(always)]
pub fn xsave_save(_area: &mut XSaveArea) {}

#[inline(always)]
pub fn xsave_restore(_area: &XSaveArea) {}

#[inline(always)]
pub fn irq_pending_mask() -> u64 {
    IRQ_PENDING_MASK.load(Ordering::Acquire)
}

#[inline(always)]
pub fn signal_irq_wake(bits: u64) {
    IRQ_PENDING_MASK.fetch_or(bits, Ordering::Release);
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("sev", options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
pub fn take_irq_pending(bits: u64) -> bool {
    let prev = IRQ_PENDING_MASK.fetch_and(!bits, Ordering::AcqRel);
    (prev & bits) != 0
}

#[inline(always)]
pub fn timer_irq_ticks() -> u64 {
    TIMER_IRQ_TICKS.load(Ordering::Acquire)
}

#[inline(always)]
pub fn bump_timer_tick() -> u64 {
    TIMER_IRQ_TICKS.fetch_add(1, Ordering::AcqRel) + 1
}

/// Reads the ARMv8 generic virtual counter (`CNTVCT_EL0`).
#[inline(always)]
pub fn read_cntvct() -> u64 {
    let mut val: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Reads the ARMv8 generic counter frequency (`CNTFRQ_EL0`) in Hz.
#[inline(always)]
pub fn read_cntfrq() -> u64 {
    let mut val: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Installs the EL1 exception vector base (`VBAR_EL1`).
///
/// # Safety
/// `vector_table_addr` must be 2048-byte aligned and map valid exception stubs.
#[inline(always)]
pub unsafe fn write_vbar_el1(vector_table_addr: u64) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr vbar_el1, {0}",
            "isb",
            in(reg) vector_table_addr,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = vector_table_addr;
}

#[inline(always)]
pub fn interrupts_enabled() -> bool {
    let mut daif: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack, preserves_flags));
    }
    // DAIF bit 7 is IRQ mask (I): 0 means enabled.
    (daif & (1 << 7)) == 0
}

/// Saves `DAIF` and masks IRQ/FIQ (`daifset #0b0011`).
///
/// # Safety
/// Must be paired with [`restore_daif`] on the same core.
#[inline(always)]
pub unsafe fn save_daif_disable() -> u64 {
    let mut daif: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "mrs {0}, daif",
            "msr daifset, #3",
            out(reg) daif,
            options(nomem, nostack, preserves_flags)
        );
    }
    daif
}

/// Restores a previously saved `DAIF` register value.
///
/// # Safety
/// `saved` must originate from [`save_daif_disable`] on this core.
#[inline(always)]
pub unsafe fn restore_daif(saved: u64) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr daif, {0}",
            in(reg) saved,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = saved;
}

#[inline(always)]
pub fn halt_forever() -> ! {
    loop {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            core::arch::asm!("msr daifset, #0xf", "wfe", options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        core::hint::spin_loop();
    }
}

/// # Safety
/// Caller must be in EL1 with maskable interrupts disabled.
#[inline(always)]
pub unsafe fn halt_until_irq() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    core::hint::spin_loop();
}

/// # Safety
/// Caller must be in EL1 with maskable interrupts disabled.
#[inline(always)]
pub unsafe fn wait_for_irq_wake() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    core::hint::spin_loop();
}

/// Transitions to EL0 user mode via `ERET` using `TTBR0_EL1`, `TPIDR_EL1`, `SP_EL0`,
/// `ELR_EL1`, and `SPSR_EL1`.
///
/// # Safety
/// Caller must ensure `ttbr0_phys` maps `frame.elr_el1` and `frame.sp_el0` for EL0 access.
#[inline(never)]
pub unsafe fn enter_el0_trapframe(
    ttbr0_phys: u64,
    cpu_local_ptr: u64,
    frame: &TrapFrame,
) -> ! {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        super::paging::write_ttbr0(ttbr0_phys);
        core::arch::asm!(
            "msr tpidr_el1, {tpidr}",
            "msr sp_el0, {sp0}",
            "msr elr_el1, {elr}",
            "msr spsr_el1, {spsr}",
            "mov x0, {arg0}",
            "isb",
            "eret",
            tpidr = in(reg) cpu_local_ptr,
            sp0 = in(reg) frame.sp_el0,
            elr = in(reg) frame.elr_el1,
            spsr = in(reg) frame.spsr_el1,
            arg0 = in(reg) frame.x[0],
            options(noreturn)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    {
        let _ = (ttbr0_phys, cpu_local_ptr, frame);
        halt_forever()
    }
}
