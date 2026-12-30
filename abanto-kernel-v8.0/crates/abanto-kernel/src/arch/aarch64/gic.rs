//! AArch64 Generic Interrupt Controller (GICv2 / GICv3) & ARMv8 Generic Timer Scaffold

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Default QEMU `virt` machine GICv2/v3 MMIO bases (override via DTB/ACPI MADT GICC/GICD/GICR).
pub const QEMU_VIRT_GICD_PHYS: u64 = 0x0800_0000;
pub const QEMU_VIRT_GICC_PHYS: u64 = 0x0801_0000;
pub const QEMU_VIRT_GICR_PHYS: u64 = 0x080A_0000;

/// PPI IRQ number for the ARMv8 non-secure virtual timer (`CNTV`).
pub const GIC_PPI_VIRTUAL_TIMER: u32 = 27;

static GIC_INITIALIZED: AtomicBool = AtomicBool::new(false);
static GICD_BASE: AtomicU64 = AtomicU64::new(0);
static GICR_BASE: AtomicU64 = AtomicU64::new(0);
static GICC_BASE: AtomicU64 = AtomicU64::new(0);
static GENERIC_TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn configure_mmio_bases(gicd_virt: u64, gicc_virt: u64) {
    GICD_BASE.store(gicd_virt, Ordering::Release);
    GICC_BASE.store(gicc_virt, Ordering::Release);
}

pub fn configure_mmio_bases_v3(gicd_virt: u64, gicr_virt: u64, gicc_virt: u64) {
    GICD_BASE.store(gicd_virt, Ordering::Release);
    GICR_BASE.store(gicr_virt, Ordering::Release);
    GICC_BASE.store(gicc_virt, Ordering::Release);
}

pub fn gicr_mmio_base() -> u64 {
    GICR_BASE.load(Ordering::Acquire)
}

/// Initializes the BSP GIC distributor and CPU interface.
pub fn init_bsp_gic() -> u32 {
    let gicd = GICD_BASE.load(Ordering::Acquire);
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if gicd != 0 && gicc != 0 {
        unsafe {
            // GICD_CTLR: enable Group 0/1 forwarding
            core::ptr::write_volatile(gicd as *mut u32, 1);
            // GICC_PMR: unmask all priority levels
            core::ptr::write_volatile((gicc + 0x04) as *mut u32, 0xFF);
            // GICC_CTLR: enable CPU interface
            core::ptr::write_volatile(gicc as *mut u32, 1);
        }
        GIC_INITIALIZED.store(true, Ordering::Release);
    }
    GENERIC_TIMER_ACTIVE.store(super::cpu::read_cntfrq() != 0, Ordering::Release);
    super::smp::current_cpu_id()
}

pub fn enable_cpu_interface() {
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if gicc != 0 {
        unsafe {
            core::ptr::write_volatile((gicc + 0x04) as *mut u32, 0xFF);
            core::ptr::write_volatile(gicc as *mut u32, 1);
        }
    }
}

pub fn gic_is_initialized() -> bool {
    GIC_INITIALIZED.load(Ordering::Acquire)
}

pub fn is_in_service(_irq_id: u32) -> bool {
    false
}

pub fn eoi(irq_id: u32) {
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if gicc != 0 {
        unsafe {
            core::ptr::write_volatile((gicc + 0x10) as *mut u32, irq_id);
        }
    }
}

/// Sends a Software Generated Interrupt (`SGI`) to a target core via `GICD_SGIR`.
pub fn send_sgi(dest_cpu_hw_id: u32, sgi_id: u8) {
    let gicd = GICD_BASE.load(Ordering::Acquire);
    if gicd != 0 {
        let target_list = 1u32 << (dest_cpu_hw_id & 0x7);
        let sgir = (target_list << 16) | ((sgi_id as u32) & 0x0F);
        unsafe {
            core::ptr::write_volatile((gicd + 0xF00) as *mut u32, sgir);
        }
    }
}

/// Broadcasts an inner-shareable TLB invalidation across all cores.
/// On ARMv8, `tlbi` `*is` instructions are broadcast in hardware by the interconnect.
pub fn broadcast_tlb_shootdown(_root_phys: u64, context_id: u16, vaddr: u64) {
    if vaddr == u64::MAX {
        super::paging::flush_asid(context_id);
    } else {
        super::paging::flush_page(vaddr);
    }
}

pub fn process_local_tlb_shootdown() {}

#[inline(always)]
pub fn generic_timer_active() -> bool {
    GENERIC_TIMER_ACTIVE.load(Ordering::Acquire)
}

/// Arms the ARMv8 non-secure virtual timer (`CNTV_TVAL_EL0` / `CNTV_CTL_EL0`) for `ms` ms.
pub fn arm_generic_timer_ms(ms: u64) {
    let freq = super::cpu::read_cntfrq();
    if freq == 0 {
        return;
    }
    let ticks = (freq / 1000).saturating_mul(ms.max(1));
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr cntv_tval_el0, {t}",
            "msr cntv_ctl_el0, {c}",
            "isb",
            t = in(reg) ticks,
            c = in(reg) 1u64,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = ticks;
}

pub fn disarm_generic_timer() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr cntv_ctl_el0, {c}",
            "isb",
            c = in(reg) 0u64,
            options(nomem, nostack, preserves_flags)
        );
    }
}

pub fn controller_mode_name() -> &'static str {
    if GIC_INITIALIZED.load(Ordering::Acquire) {
        "GICv2/v3"
    } else {
        "GIC-uninitialized"
    }
}

pub fn timer_mode_name() -> &'static str {
    if GENERIC_TIMER_ACTIVE.load(Ordering::Acquire) {
        "ARMv8-CNTV"
    } else {
        "No-Timer"
    }
}
