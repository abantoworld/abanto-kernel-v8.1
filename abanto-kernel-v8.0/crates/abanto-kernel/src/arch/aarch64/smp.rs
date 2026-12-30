//! AArch64 SMP Core Topology, Per-Core `CpuLocal` (`TPIDR_EL1`), Lock-Free Work-Stealing
//! Run-Queues, and PSCI `CPU_ON` (`smc #0` / `hvc #0`) Secondary Core Bring-Up (`#![no_std]`, zero-heap).

use crate::hw::acpi::AcpiDiscovery;
use crate::mm::frame::PerCoreFrameArena;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

/// PSCI v0.2+ 64-bit `CPU_ON` SMC/HVC function identifier.
pub const PSCI_CPU_ON_SMC64: u64 = 0xC400_0003;

pub const MAX_CPUS: usize = 64;
pub const PER_CORE_QUEUE_CAP: usize = 32;
pub const NO_DOMAIN_IDX: u32 = u32::MAX;
pub const ADM_SANDBOX_CPU_IDX: u32 = 0xFFFF_FFFE;

/// Fixed zero-heap 32-slot lock-free MPMC ring queue using atomic `head`/`tail` cursors
/// and `[AtomicU32; 32]` domain ID slots (`0` = empty slot sentinel).
#[repr(C, align(64))]
pub struct LockFreeRunQueue {
    pub head: AtomicUsize,
    pub tail: AtomicUsize,
    pub slots: [AtomicU32; PER_CORE_QUEUE_CAP],
    pub dispatched_count: AtomicU64,
    pub stolen_count: AtomicU64,
}

impl LockFreeRunQueue {
    pub const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: [const { AtomicU32::new(0) }; PER_CORE_QUEUE_CAP],
            dispatched_count: AtomicU64::new(0),
            stolen_count: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        let t = self.tail.load(Ordering::Acquire);
        let h = self.head.load(Ordering::Acquire);
        t.wrapping_sub(h).min(PER_CORE_QUEUE_CAP)
    }

    /// Lock-free atomic push into the ring queue. Returns `false` if full or invalid (`0`).
    pub fn push(&self, domain_id: u32) -> bool {
        if domain_id == 0 {
            return false;
        }
        let saved_daif = unsafe { super::cpu::save_daif_disable() };

        let mut pushed = false;
        for _ in 0..64 {
            let t = self.tail.load(Ordering::Acquire);
            let h = self.head.load(Ordering::Acquire);
            if t.wrapping_sub(h) >= PER_CORE_QUEUE_CAP {
                break;
            }
            let idx = t & (PER_CORE_QUEUE_CAP - 1);
            if self.slots[idx].load(Ordering::Acquire) != 0 {
                core::hint::spin_loop();
                continue;
            }
            if self
                .tail
                .compare_exchange_weak(t, t.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.slots[idx].store(domain_id, Ordering::Release);
                pushed = true;
                break;
            }
            core::hint::spin_loop();
        }

        unsafe {
            super::cpu::restore_daif(saved_daif);
        }
        pushed
    }

    #[inline]
    fn dequeue_internal(&self, is_steal: bool) -> Option<u32> {
        for _ in 0..16 {
            let h = self.head.load(Ordering::Acquire);
            let t = self.tail.load(Ordering::Acquire);
            if t.wrapping_sub(h) == 0 {
                return None;
            }
            let idx = h & (PER_CORE_QUEUE_CAP - 1);
            let val = self.slots[idx].load(Ordering::Acquire);
            if val == 0 {
                core::hint::spin_loop();
                continue;
            }
            if self
                .head
                .compare_exchange_weak(h, h.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let taken = self.slots[idx].swap(0, Ordering::AcqRel);
                if taken != 0 {
                    if is_steal {
                        self.stolen_count.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.dispatched_count.fetch_add(1, Ordering::Relaxed);
                    }
                    return Some(taken);
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    #[inline]
    pub fn pop(&self) -> Option<u32> {
        self.dequeue_internal(false)
    }

    #[inline]
    pub fn steal(&self) -> Option<u32> {
        self.dequeue_internal(true)
    }
}

/// Per-CPU state addressed via `TPIDR_EL1` (EL1) on AArch64.
#[repr(C, align(64))]
pub struct CpuLocal {
    pub self_ptr: u64,
    pub cpu_id: u32,
    pub lapic_id: u32,
    pub current_domain: AtomicU32,
    pub current_domain_idx: AtomicU32,
    pub remaining_quantum: AtomicU32,
    pub idle_ticks: AtomicU64,
    pub preempt_count: AtomicU64,
    pub timer_ticks: AtomicU64,
    pub shootdown_ack_count: AtomicU64,
    pub tlb_flush_pending: AtomicBool,
    pub online: AtomicBool,
    pub is_bsp: bool,
    pub numa_node: AtomicU8,
    pub local_epoch: AtomicU64,
    pub in_quiescent: AtomicBool,
    pub frame_arena: UnsafeCell<PerCoreFrameArena>,
    pub run_queue: LockFreeRunQueue,
}

unsafe impl Sync for CpuLocal {}

impl CpuLocal {
    pub const fn empty() -> Self {
        Self {
            self_ptr: 0,
            cpu_id: 0,
            lapic_id: 0,
            current_domain: AtomicU32::new(0),
            current_domain_idx: AtomicU32::new(NO_DOMAIN_IDX),
            remaining_quantum: AtomicU32::new(8),
            idle_ticks: AtomicU64::new(0),
            preempt_count: AtomicU64::new(0),
            timer_ticks: AtomicU64::new(0),
            shootdown_ack_count: AtomicU64::new(0),
            tlb_flush_pending: AtomicBool::new(false),
            online: AtomicBool::new(false),
            is_bsp: false,
            numa_node: AtomicU8::new(0),
            local_epoch: AtomicU64::new(0),
            in_quiescent: AtomicBool::new(true),
            frame_arena: UnsafeCell::new(PerCoreFrameArena::empty()),
            run_queue: LockFreeRunQueue::new(),
        }
    }
}

static mut CPU_LOCALS: [CpuLocal; MAX_CPUS] = [const { CpuLocal::empty() }; MAX_CPUS];
static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);
static TOTAL_CPUS: AtomicUsize = AtomicUsize::new(1);
static SCHEDULER_READY: AtomicBool = AtomicBool::new(false);

/// PSCI conduit selection (`Hvc` for hypervisors/QEMU `virt`, `Smc` for bare-metal TF-A).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PsciMethod {
    Hvc,
    Smc,
}

#[inline(always)]
fn write_tpidr_el1(val: u64) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("msr tpidr_el1, {}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = val;
}

#[inline(always)]
fn read_tpidr_el1() -> u64 {
    let mut val: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el1", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Initializes BSP (`CPU_LOCALS[0]`) and binds `TPIDR_EL1` to `&CPU_LOCALS[0]`.
///
/// # Safety
/// Must be called once during early BSP boot before enabling interrupts or APs.
pub unsafe fn init_bsp_cpu_local() -> u64 {
    let bsp_hw_id = current_cpu_id();
    unsafe {
        let ptr = core::ptr::addr_of_mut!(CPU_LOCALS[0]);
        (*ptr).self_ptr = ptr as u64;
        (*ptr).cpu_id = 0;
        (*ptr).lapic_id = bsp_hw_id;
        (*ptr).is_bsp = true;
        (*ptr).online.store(true, Ordering::Release);
        write_tpidr_el1(ptr as u64);
        ptr as u64
    }
}

/// Assigns ACPI SRAT NUMA node IDs to populated `CpuLocal` slots (no-op when SRAT absent).
pub fn assign_cpu_numa_nodes(acpi: Option<&AcpiDiscovery>) {
    let Some(info) = acpi else {
        return;
    };
    if !info.has_srat {
        return;
    }
    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    for idx in 0..total {
        let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) };
        let node = info.numa_node_for_lapic(cpu.lapic_id);
        cpu.numa_node.store(node, Ordering::Release);
    }
}

/// Returns the calling core's `&'static CpuLocal` directly from `TPIDR_EL1` (fallback `CPU_LOCALS[0]`).
#[inline(always)]
pub fn current_cpu() -> &'static CpuLocal {
    let ptr = read_tpidr_el1();
    if ptr != 0 {
        return unsafe { &*(ptr as *const CpuLocal) };
    }
    let idx = (current_cpu_id() as usize).min(MAX_CPUS - 1);
    unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) }
}

#[inline(always)]
pub fn current_cpu_ptr() -> u64 {
    current_cpu() as *const CpuLocal as u64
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
pub fn total_cpu_count() -> usize {
    TOTAL_CPUS.load(Ordering::Acquire)
}

#[inline(always)]
pub fn cpu_local(idx: usize) -> Option<&'static CpuLocal> {
    if idx < MAX_CPUS {
        Some(unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) })
    } else {
        None
    }
}

/// Atomically marks `peer_idx`'s `tlb_flush_pending` if online and returns its hardware ID.
#[inline]
pub fn mark_peer_tlb_flush_if_online(peer_idx: usize) -> Option<u32> {
    if peer_idx >= MAX_CPUS {
        return None;
    }
    let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[peer_idx]) };
    if cpu.online.load(Ordering::Acquire) {
        cpu.tlb_flush_pending.store(true, Ordering::Release);
        Some(cpu.lapic_id)
    } else {
        None
    }
}

pub fn enqueue_on_core(cpu_idx: usize, domain_id: u32) -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire).max(1).min(MAX_CPUS);
    let target = cpu_idx % total;
    unsafe {
        let tgt = &*core::ptr::addr_of!(CPU_LOCALS[target]);
        if tgt.online.load(Ordering::Acquire) {
            return tgt.run_queue.push(domain_id);
        }
        for offset in 0..total {
            let idx = (target + offset) % total;
            let c = &*core::ptr::addr_of!(CPU_LOCALS[idx]);
            if c.online.load(Ordering::Acquire) && c.run_queue.push(domain_id) {
                return true;
            }
        }
    }
    false
}

/// Lock-free dequeue for `my_cpu`: checks local ring queue first, then steals from busiest peer.
pub fn pop_or_steal_domain(my_cpu: usize) -> Option<u32> {
    let cpu_idx = my_cpu.min(MAX_CPUS - 1);
    let mine = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[cpu_idx]) };
    if let Some(id) = mine.run_queue.pop() {
        return Some(id);
    }

    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    let mut busiest_idx: Option<usize> = None;
    let mut busiest_len: usize = 0;

    for i in 0..total {
        if i == cpu_idx {
            continue;
        }
        let peer = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if !peer.online.load(Ordering::Acquire) {
            continue;
        }
        let qlen = peer.run_queue.len();
        if qlen > busiest_len {
            busiest_len = qlen;
            busiest_idx = Some(i);
        }
    }

    if let Some(b) = busiest_idx {
        let busiest = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[b]) };
        if let Some(id) = busiest.run_queue.steal() {
            return Some(id);
        }
    }

    for i in 0..total {
        if i == cpu_idx {
            continue;
        }
        let peer = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if peer.online.load(Ordering::Acquire) {
            if let Some(id) = peer.run_queue.steal() {
                return Some(id);
            }
        }
    }
    None
}

/// Returns `true` if any online CPU's lock-free run-queue currently holds a ready domain.
#[inline]
pub fn any_queue_nonempty() -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    for i in 0..total {
        let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if cpu.online.load(Ordering::Acquire) && cpu.run_queue.len() > 0 {
            return true;
        }
    }
    false
}

#[inline(always)]
pub fn signal_scheduler_ready() {
    SCHEDULER_READY.store(true, Ordering::Release);
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("sev", options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
pub fn is_scheduler_ready() -> bool {
    SCHEDULER_READY.load(Ordering::Acquire)
}

/// Secondary core EL1 entry point invoked by PSCI `CPU_ON`.
#[no_mangle]
pub extern "C" fn arm64_secondary_el1_entry(context_id: u64) -> ! {
    let idx = (context_id as usize).min(MAX_CPUS - 1);
    unsafe {
        let slot = core::ptr::addr_of_mut!(CPU_LOCALS[idx]);
        (*slot).self_ptr = slot as u64;
        (*slot).cpu_id = idx as u32;
        (*slot).lapic_id = current_cpu_id();
        (*slot).is_bsp = false;
        (*slot).online.store(true, Ordering::Release);
        write_tpidr_el1(slot as u64);
    }

    super::exceptions::install_vectors();
    super::gic::enable_cpu_interface();
    super::gic::arm_generic_timer_ms(2);
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);

    while !is_scheduler_ready() {
        #[cfg(all(target_arch = "aarch64", not(kani)))]
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "aarch64", not(kani))))]
        core::hint::spin_loop();
    }

    crate::proc::scheduler::ap_scheduler_loop(idx)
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
    let max_n = target_cores.max(1).min(MAX_CPUS as u32);
    TOTAL_CPUS.store(max_n as usize, Ordering::Release);
    if entry_phys == 0 || max_n <= 1 {
        TOTAL_CPUS.store(online_cpu_count() as usize, Ordering::Release);
        return online_cpu_count();
    }
    let bsp_id = current_cpu_id();
    for core_id in 0..max_n {
        if core_id == bsp_id {
            continue;
        }
        let rc = unsafe { psci_cpu_on(core_id as u64, entry_phys, core_id as u64, method) };
        if rc == 0 {
            let before = online_cpu_count();
            let mut spins = 0u32;
            while online_cpu_count() == before && spins < 200_000 {
                core::hint::spin_loop();
                spins += 1;
            }
        }
    }
    let online = online_cpu_count();
    TOTAL_CPUS.store((online as usize).max(1), Ordering::Release);
    online
}
