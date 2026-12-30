//! AArch64 Generic Interrupt Controller (GICv2 / GICv3) & ARMv8 Generic Timer Scaffold

use crate::hw::pcie::{config_read16, find_pci_capability, PciDeviceInfo};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const LAPIC_TIMER_VECTOR: u8 = 0x20;
pub const IRQ_VEC_NVME: u8 = 0x30;
pub const IRQ_VEC_NIC: u8 = 0x31;
pub const IRQ_VEC_XHCI: u8 = 0x32;
pub const IRQ_VEC_SERIAL: u8 = 0x33;
pub const IRQ_VEC_DOORBELL: u8 = 0x34;
pub const IRQ_VEC_NVME_MQ_BASE: u8 = 0x35;
pub const IRQ_VEC_NIC_RSS_BASE: u8 = 0x38;
pub const IRQ_VEC_MSI_BASE: u8 = 0x30;
pub const IRQ_VEC_MSI_END: u8 = 0x3F;
pub const IPI_TLB_SHOOTDOWN_VECTOR: u8 = 0xF0;
pub const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF;

const PCI_CAP_ID_MSIX: u8 = 0x11;

#[inline(always)]
pub const fn nvme_vector_for_queue(q_idx: usize) -> u8 {
    if q_idx == 0 {
        IRQ_VEC_NVME
    } else if q_idx <= 3 {
        IRQ_VEC_NVME_MQ_BASE + ((q_idx - 1) as u8)
    } else {
        IRQ_VEC_NVME
    }
}

#[inline(always)]
pub const fn nic_vector_for_queue(q_idx: usize) -> u8 {
    if q_idx == 0 {
        IRQ_VEC_NIC
    } else if q_idx <= 3 {
        IRQ_VEC_NIC_RSS_BASE + ((q_idx - 1) as u8)
    } else {
        IRQ_VEC_NIC
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum IrqRouteMode {
    Msix = 1,
    Msi = 2,
    LegacyIoapic = 3,
}

#[derive(Copy, Clone, Debug)]
pub struct PciIrqRoute {
    pub mode: IrqRouteMode,
    pub vector: u8,
    pub target_core: u32,
    pub lapic_id: u32,
    pub legacy_irq: u8,
    pub cap_offset: u8,
}

static HW_IRQ_SEQ: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

#[inline(always)]
pub fn record_hw_irq(vector: u8) {
    if (IRQ_VEC_MSI_BASE..=IRQ_VEC_MSI_END).contains(&vector) {
        let idx = (vector - IRQ_VEC_MSI_BASE) as usize;
        HW_IRQ_SEQ[idx].fetch_add(1, Ordering::AcqRel);
    }
}

#[inline(always)]
pub fn hw_irq_seq(vector: u8) -> u64 {
    if (IRQ_VEC_MSI_BASE..=IRQ_VEC_MSI_END).contains(&vector) {
        let idx = (vector - IRQ_VEC_MSI_BASE) as usize;
        HW_IRQ_SEQ[idx].load(Ordering::Acquire)
    } else {
        0
    }
}

/// Default QEMU `virt` machine GICv2/v3 MMIO bases (override via DTB/ACPI MADT GICC/GICD/GICR).
pub const QEMU_VIRT_GICD_PHYS: u64 = 0x0800_0000;
pub const QEMU_VIRT_GICC_PHYS: u64 = 0x0801_0000;
pub const QEMU_VIRT_GICR_PHYS: u64 = 0x080A_0000;

/// PPI IRQ number for the ARMv8 non-secure virtual timer (`CNTV`).
pub const GIC_PPI_VIRTUAL_TIMER: u32 = 27;

static GIC_INITIALIZED: AtomicBool = AtomicBool::new(false);
static GIC_IS_V3: AtomicBool = AtomicBool::new(false);
static GICD_BASE: AtomicU64 = AtomicU64::new(0);
static GICR_BASE: AtomicU64 = AtomicU64::new(0);
static GICC_BASE: AtomicU64 = AtomicU64::new(0);
static GENERIC_TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);

const GICD_CTLR: u64 = 0x000;
const GICD_ISENABLER0: u64 = 0x100;
const GICD_SGIR: u64 = 0xF00;

const GICR_WAKER: u64 = 0x0014;
const GICR_SGI_BASE_OFFSET: u64 = 0x10000;
const GICR_ISENABLER0: u64 = 0x0100;
const GICR_IGROUPR0: u64 = 0x0080;

const GICC_CTLR: u64 = 0x00;
const GICC_PMR: u64 = 0x04;
const GICC_IAR: u64 = 0x0C;
const GICC_EOIR: u64 = 0x10;

pub fn configure_mmio_bases(gicd_virt: u64, gicc_virt: u64) {
    GICD_BASE.store(gicd_virt, Ordering::Release);
    GICC_BASE.store(gicc_virt, Ordering::Release);
    GIC_IS_V3.store(false, Ordering::Release);
}

pub fn configure_mmio_bases_v3(gicd_virt: u64, gicr_virt: u64, gicc_virt: u64) {
    GICD_BASE.store(gicd_virt, Ordering::Release);
    GICR_BASE.store(gicr_virt, Ordering::Release);
    GICC_BASE.store(gicc_virt, Ordering::Release);
    GIC_IS_V3.store(gicr_virt != 0, Ordering::Release);
}

pub fn gicr_mmio_base() -> u64 {
    GICR_BASE.load(Ordering::Acquire)
}

#[inline(always)]
pub fn is_gicv3() -> bool {
    GIC_IS_V3.load(Ordering::Acquire)
}

/// Computes this core's GICv3 redistributor frame base (128 KiB stride per core).
#[inline(always)]
fn local_gicr_frame() -> u64 {
    let base = GICR_BASE.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    let core_idx = super::smp::current_cpu_id() as u64;
    base + core_idx * 0x20000
}

fn enable_gicv3_sysregs() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        // ICC_SRE_EL1 (S3_0_C12_C12_5): enable system register interface (bit 0).
        let mut sre: u64;
        core::arch::asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre, options(nomem, nostack));
        sre |= 1;
        core::arch::asm!("msr S3_0_C12_C12_5, {}", in(reg) sre, options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
        // ICC_PMR_EL1 (S3_0_C4_C6_0): allow all interrupt priorities.
        core::arch::asm!("msr S3_0_C4_C6_0, {}", in(reg) 0xFFu64, options(nomem, nostack));
        // ICC_IGRPEN1_EL1 (S3_0_C12_C12_7): enable Group 1 non-secure interrupts.
        core::arch::asm!("msr S3_0_C12_C12_7, {}", in(reg) 1u64, options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
    }
}

fn wake_and_enable_gicr_local() {
    let gicr = local_gicr_frame();
    if gicr == 0 {
        return;
    }
    unsafe {
        // Clear ProcessorSleep (bit 1) in GICR_WAKER and wait for ChildrenAsleep (bit 2) to clear.
        let mut waker = core::ptr::read_volatile((gicr + GICR_WAKER) as *const u32);
        waker &= !(1 << 1);
        core::ptr::write_volatile((gicr + GICR_WAKER) as *mut u32, waker);
        let mut spins = 0u32;
        while (core::ptr::read_volatile((gicr + GICR_WAKER) as *const u32) & (1 << 2)) != 0
            && spins < 100_000
        {
            core::hint::spin_loop();
            spins += 1;
        }
        // Mark SGIs (0..15) and PPIs (16..31) as Group 1 non-secure.
        let sgi_base = gicr + GICR_SGI_BASE_OFFSET;
        core::ptr::write_volatile((sgi_base + GICR_IGROUPR0) as *mut u32, 0xFFFF_FFFF);
        // Enable SGIs 0..15 and virtual timer PPI 27.
        let enable_mask = 0x0000_FFFFu32 | (1u32 << GIC_PPI_VIRTUAL_TIMER);
        core::ptr::write_volatile((sgi_base + GICR_ISENABLER0) as *mut u32, enable_mask);
    }
}

/// Initializes the BSP GIC distributor and CPU interface (GICv2 or GICv3).
pub fn init_bsp_gic() -> u32 {
    let gicd = GICD_BASE.load(Ordering::Acquire);
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if is_gicv3() && gicd != 0 {
        unsafe {
            // Enable affinity routing (ARE_NS = bit 4) and Group 1 NS (bit 1).
            core::ptr::write_volatile((gicd + GICD_CTLR) as *mut u32, (1 << 4) | (1 << 1) | 1);
        }
        wake_and_enable_gicr_local();
        enable_gicv3_sysregs();
        GIC_INITIALIZED.store(true, Ordering::Release);
    } else if gicd != 0 && gicc != 0 {
        unsafe {
            // GICD_CTLR: enable Group 0/1 forwarding.
            core::ptr::write_volatile((gicd + GICD_CTLR) as *mut u32, 1);
            // Enable SGIs 0..15 and CNTV virtual timer PPI 27.
            let enable_mask = 0x0000_FFFFu32 | (1u32 << GIC_PPI_VIRTUAL_TIMER);
            core::ptr::write_volatile((gicd + GICD_ISENABLER0) as *mut u32, enable_mask);
            // GICC_PMR: unmask all priority levels.
            core::ptr::write_volatile((gicc + GICC_PMR) as *mut u32, 0xFF);
            // GICC_CTLR: enable CPU interface.
            core::ptr::write_volatile((gicc + GICC_CTLR) as *mut u32, 1);
        }
        GIC_INITIALIZED.store(true, Ordering::Release);
    }
    GENERIC_TIMER_ACTIVE.store(super::cpu::read_cntfrq() != 0, Ordering::Release);
    super::smp::current_cpu_id()
}

pub fn enable_cpu_interface() {
    if is_gicv3() {
        wake_and_enable_gicr_local();
        enable_gicv3_sysregs();
        return;
    }
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if gicc != 0 {
        unsafe {
            core::ptr::write_volatile((gicc + GICC_PMR) as *mut u32, 0xFF);
            core::ptr::write_volatile((gicc + GICC_CTLR) as *mut u32, 1);
        }
    }
}

pub fn gic_is_initialized() -> bool {
    GIC_INITIALIZED.load(Ordering::Acquire)
}

pub fn is_in_service(_irq_id: u32) -> bool {
    false
}

/// Acknowledges the highest-priority pending IRQ (`ICC_IAR1_EL1` on GICv3, `GICC_IAR` on GICv2).
pub fn acknowledge_irq() -> u32 {
    if is_gicv3() {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            let iar: u64;
            core::arch::asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nomem, nostack));
            return (iar & 0x00FF_FFFF) as u32;
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        {
            return 1023;
        }
    }
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if gicc != 0 {
        unsafe { core::ptr::read_volatile((gicc + GICC_IAR) as *const u32) & 0x3FF }
    } else {
        1023
    }
}

pub fn eoi(irq_id: u32) {
    if is_gicv3() {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            core::arch::asm!(
                "msr S3_0_C12_C12_1, {}",
                in(reg) (irq_id as u64),
                options(nomem, nostack)
            );
            core::arch::asm!("isb", options(nomem, nostack));
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        let _ = irq_id;
        return;
    }
    let gicc = GICC_BASE.load(Ordering::Acquire);
    if gicc != 0 {
        unsafe {
            core::ptr::write_volatile((gicc + GICC_EOIR) as *mut u32, irq_id);
        }
    }
}

/// Sends a Software Generated Interrupt (`SGI`) to a target core.
pub fn send_sgi(dest_cpu_hw_id: u32, sgi_id: u8) {
    if is_gicv3() {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            let target_list = 1u64 << (dest_cpu_hw_id & 0x0F);
            let sgi_val = ((sgi_id as u64 & 0x0F) << 24) | target_list;
            // ICC_SGI1R_EL1 = S3_0_C12_C11_5
            core::arch::asm!("msr S3_0_C12_C11_5, {}", in(reg) sgi_val, options(nomem, nostack));
            core::arch::asm!("isb", options(nomem, nostack));
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        let _ = (dest_cpu_hw_id, sgi_id);
        return;
    }
    let gicd = GICD_BASE.load(Ordering::Acquire);
    if gicd != 0 {
        let target_list = 1u32 << (dest_cpu_hw_id & 0x7);
        let sgir = (target_list << 16) | ((sgi_id as u32) & 0x0F);
        unsafe {
            core::ptr::write_volatile((gicd + GICD_SGIR) as *mut u32, sgir);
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
    if !GIC_INITIALIZED.load(Ordering::Acquire) {
        "GIC-uninitialized"
    } else if is_gicv3() {
        "GICv3"
    } else {
        "GICv2"
    }
}

pub fn timer_mode_name() -> &'static str {
    if GENERIC_TIMER_ACTIVE.load(Ordering::Acquire) {
        "ARMv8-CNTV"
    } else {
        "No-Timer"
    }
}

#[inline(always)]
pub fn apic_is_initialized() -> bool {
    gic_is_initialized()
}

#[inline(always)]
pub fn x2apic_active() -> bool {
    false
}

#[inline(always)]
pub fn tsc_deadline_active() -> bool {
    generic_timer_active()
}

/// Returns the number of hardware MSI-X table entries exposed by `dev`, or `0` if absent.
pub fn msix_table_size(dev: &PciDeviceInfo) -> u16 {
    let ecam = if dev.ecam_base_phys != 0 {
        Some(dev.ecam_base_phys)
    } else {
        None
    };
    let Some(cap) = find_pci_capability(dev, PCI_CAP_ID_MSIX) else {
        return 0;
    };
    let ctrl = config_read16(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 2);
    (ctrl & 0x07FF).saturating_add(1)
}

/// Routes a PCIe MSI-X entry on AArch64 when a GIC ITS/GICv2m doorbell is available.
/// Without an ITS translation doorbell configured, safely returns `None` so callers
/// do not program an invalid x86 LAPIC physical doorbell address (`0xFEE0_0000`).
pub fn route_pci_msix_entry(
    _dev: &PciDeviceInfo,
    _entry_idx: u16,
    _vector: u8,
    _target_core: u32,
) -> Option<PciIrqRoute> {
    None
}
