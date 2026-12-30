//! AArch64 SMP Core Topology & PSCI `CPU_ON` (`smc #0` / `hvc #0`) Secondary Core Bring-Up

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// PSCI v0.2+ 64-bit `CPU_ON` SMC/HVC function identifier.
pub const PSCI_CPU_ON_SMC64: u64 = 0xC400_0003;

pub const MAX_CPUS: usize = 64;
pub const NO_DOMAIN_IDX: u32 = u32::MAX;
pub const ADM_SANDBOX_CPU_IDX: usize = 0;

static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);
static SCHEDULER_READY: AtomicBool = AtomicBool::new(false);

/// PSCI conduit selection (`Hvc` for hypervisors/QEMU `virt`, `Smc` for bare-metal TF-A).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PsciMethod {
    Hvc,
    Smc,
}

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

/// Secondary core EL1 entry point invoked by PSCI `CPU_ON`.
#[no_mangle]
pub extern "C" fn arm64_secondary_el1_entry(_context_id: u64) -> ! {
    super::exceptions::install_vectors();
    super::gic::enable_cpu_interface();
    super::gic::arm_generic_timer_ms(2);
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);

    while !SCHEDULER_READY.load(Ordering::Acquire) {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        core::hint::spin_loop();
    }

    loop {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        core::hint::spin_loop();
    }
}

/// Invokes PSCI `CPU_ON` via `HVC #0` or `SMC #0` to boot a secondary core.
///
/// # Safety
/// `entry_phys` must be a valid physical entry point mapped for secondary CPU bootstrap.
pub unsafe fn psci_cpu_on(
    target_mpidr: u64,
    entry_phys: u64,
    context_id: u64,
    method: PsciMethod,
) -> i64 {
    let mut ret: i64 = -1;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        match method {
            PsciMethod::Hvc => {
                core::arch::asm!(
                    "hvc #0",
                    inlateout("x0") PSCI_CPU_ON_SMC64 => ret,
                    in("x1") target_mpidr,
                    in("x2") entry_phys,
                    in("x3") context_id,
                    options(nostack, preserves_flags)
                );
            }
            PsciMethod::Smc => {
                core::arch::asm!(
                    "smc #0",
                    inlateout("x0") PSCI_CPU_ON_SMC64 => ret,
                    in("x1") target_mpidr,
                    in("x2") entry_phys,
                    in("x3") context_id,
                    options(nostack, preserves_flags)
                );
            }
        }
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = (target_mpidr, entry_phys, context_id, method);
    ret
}

/// Backwards-compatible wrapper invoking PSCI `CPU_ON` via `HVC #0`.
///
/// # Safety
/// `entry_phys` must be a valid physical entry point mapped for secondary CPU bootstrap.
pub unsafe fn psci_cpu_on_hvc(target_mpidr: u64, entry_phys: u64, context_id: u64) -> i64 {
    unsafe { psci_cpu_on(target_mpidr, entry_phys, context_id, PsciMethod::Hvc) }
}

/// Brings up secondary AArch64 cores using PSCI `CPU_ON` up to `target_cores`.
/// `entry_phys` should be the physical address of `arm64_secondary_el1_entry` (0 skips wake).
pub fn init_smp_cores(target_cores: u32, entry_phys: u64, method: PsciMethod) -> u32 {
    if entry_phys == 0 || target_cores <= 1 {
        return online_cpu_count();
    }
    let bsp_id = current_cpu_id();
    let max_n = target_cores.min(MAX_CPUS as u32);
    for core_id in 0..max_n {
        if core_id == bsp_id {
            continue;
        }
        let rc = unsafe { psci_cpu_on(core_id as u64, entry_phys, core_id as u64, method) };
        if rc == 0 {
            // Core boot accepted; wait briefly for ONLINE_CPUS to bump.
            let before = online_cpu_count();
            let mut spins = 0u32;
            while online_cpu_count() == before && spins < 200_000 {
                core::hint::spin_loop();
                spins += 1;
            }
        }
    }
    online_cpu_count()
}
