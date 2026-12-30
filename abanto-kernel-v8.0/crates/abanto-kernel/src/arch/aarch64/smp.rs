//! AArch64 SMP Core Topology & PSCI `CPU_ON` Secondary Boot Scaffold

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// PSCI v0.2+ 64-bit `CPU_ON` SMC/HVC function identifier.
pub const PSCI_CPU_ON_SMC64: u64 = 0xC400_0003;

pub const MAX_CPUS: usize = 64;
pub const NO_DOMAIN_IDX: u32 = u32::MAX;
pub const ADM_SANDBOX_CPU_IDX: usize = 0;

static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);
static SCHEDULER_READY: AtomicBool = AtomicBool::new(false);

#[inline(always)]
pub fn current_cpu_id() -> u32 {
    let mut mpidr: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack, preserves_flags));
    }
    (mpidr & 0xFF) as u32
}

#[inline(always)]
pub fn online_cpu_count() -> u32 {
    ONLINE_CPUS.load(Ordering::Acquire)
}

#[inline(always)]
pub fn signal_scheduler_ready() {
    SCHEDULER_READY.store(true, Ordering::Release);
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("sev", options(nomem, nostack, preserves_flags));
    }
}

/// Invokes PSCI `CPU_ON` via `HVC #0` (QEMU `virt` / EL1 under hypervisor) to boot a secondary core.
///
/// # Safety
/// `entry_phys` must be a valid physical entry point mapped for secondary CPU bootstrap.
pub unsafe fn psci_cpu_on_hvc(target_mpidr: u64, entry_phys: u64, context_id: u64) -> i64 {
    let mut ret: i64 = -1;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inlateout("x0") PSCI_CPU_ON_SMC64 => ret,
            in("x1") target_mpidr,
            in("x2") entry_phys,
            in("x3") context_id,
            options(nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = (target_mpidr, entry_phys, context_id);
    if ret == 0 {
        ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
    }
    ret
}
