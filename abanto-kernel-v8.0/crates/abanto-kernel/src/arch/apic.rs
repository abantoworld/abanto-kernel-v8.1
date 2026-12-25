//! Local APIC (xAPIC MMIO) Timer Calibration, Preemptive Quantums & Hardware IPI TLB Shootdown
//!
//! Strictly `#![no_std]` and zero-heap. All synchronization uses atomic registers & spin-locks
//! that poll pending local TLB shootdowns to prevent cross-core `IF=0` deadlocks.

use crate::arch::cpu::{rdmsr, wrmsr};
use crate::arch::serial::{inb, outb};
use crate::mm::frame::hhdm_offset;
use crate::mm::paging::{
    flush_tlb_all, invlpg, invpcid_single_addr, invpcid_single_context, pcid_is_active, read_cr3,
    AddressSpace, FLAG_CACHE_DISABLE, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_WRITABLE,
};
use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};

pub const LAPIC_TIMER_VECTOR: u8 = 0x20; // 32
pub const IPI_TLB_SHOOTDOWN_VECTOR: u8 = 0xF0; // 240
pub const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF; // 255

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

// xAPIC MMIO Register Offsets
const LAPIC_REG_ID: usize = 0x020;
const LAPIC_REG_TPR: usize = 0x080;
const LAPIC_REG_EOI: usize = 0x0B0;
const LAPIC_REG_SVR: usize = 0x0F0;
const LAPIC_REG_ISR_BASE: usize = 0x100;
const LAPIC_REG_ESR: usize = 0x280;
const LAPIC_REG_ICR_LO: usize = 0x300;
const LAPIC_REG_ICR_HI: usize = 0x310;
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INIT: usize = 0x380;
const LAPIC_REG_TIMER_CUR: usize = 0x390;
const LAPIC_REG_TIMER_DIV: usize = 0x3E0;

const LAPIC_TIMER_PERIODIC: u32 = 1 << 17;
const LAPIC_TIMER_MASKED: u32 = 1 << 16;
const LAPIC_DIV_BY_16: u32 = 0x03;

/// Conservative fallback initial count for ~2 ms @ 62.5 MHz APIC bus clock (/16 = ~125,000).
const DEFAULT_2MS_TICKS: u32 = 125_000;

static LAPIC_VIRT_BASE: AtomicU64 = AtomicU64::new(0);
static APIC_READY: AtomicBool = AtomicBool::new(false);
static LAPIC_2MS_INIT_COUNT: AtomicU32 = AtomicU32::new(DEFAULT_2MS_TICKS);

struct TlbShootdownSlot {
    lock: AtomicBool,
    target_cr3: AtomicU64,
    target_pcid: AtomicU16,
    target_vaddr: AtomicU64,
    expected_acks: AtomicU32,
    ack_count: AtomicU32,
    generation: AtomicU64,
}

impl TlbShootdownSlot {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            target_cr3: AtomicU64::new(0),
            target_pcid: AtomicU16::new(0),
            target_vaddr: AtomicU64::new(0),
            expected_acks: AtomicU32::new(0),
            ack_count: AtomicU32::new(0),
            generation: AtomicU64::new(0),
        }
    }
}

static SHOOTDOWN_SLOT: TlbShootdownSlot = TlbShootdownSlot::new();

#[inline(always)]
pub fn apic_is_initialized() -> bool {
    APIC_READY.load(Ordering::Acquire)
}

#[inline(always)]
unsafe fn lapic_read(offset: usize) -> u32 {
    let base = LAPIC_VIRT_BASE.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    unsafe { core::ptr::read_volatile((base + offset as u64) as *const u32) }
}

#[inline(always)]
unsafe fn lapic_write(offset: usize, val: u32) {
    let base = LAPIC_VIRT_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    unsafe { core::ptr::write_volatile((base + offset as u64) as *mut u32, val) };
}

#[inline(always)]
pub fn current_lapic_id() -> u32 {
    if !apic_is_initialized() {
        return 0;
    }
    unsafe { (lapic_read(LAPIC_REG_ID) >> 24) & 0xFF }
}

/// Returns `true` if the Local APIC In-Service Register (ISR) currently has `vector` set.
#[inline(always)]
pub fn is_lapic_in_service(vector: u8) -> bool {
    if !apic_is_initialized() {
        return false;
    }
    let reg_off = LAPIC_REG_ISR_BASE + ((vector as usize >> 5) * 0x10);
    let bit = 1u32 << (vector & 31);
    unsafe { (lapic_read(reg_off) & bit) != 0 }
}

#[inline(always)]
pub fn lapic_eoi() {
    if apic_is_initialized() {
        unsafe { lapic_write(LAPIC_REG_EOI, 0) };
    }
}

/// Calibrates the Local APIC timer using PIT Channel 2 (port 0x61/0x42/0x43) for ~10 ms
/// to derive a deterministic ~2 ms periodic quantum counter.
fn calibrate_lapic_timer_2ms() -> u32 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        lapic_write(LAPIC_REG_LVT_TIMER, LAPIC_TIMER_MASKED | (LAPIC_TIMER_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_DIV, LAPIC_DIV_BY_16);

        // Configure PIT Ch2 one-shot for ~10 ms (11932 ticks @ 1.193182 MHz)
        let mut gate = inb(0x61);
        gate = (gate & 0xFC) | 0x01; // Gate Ch2 high, speaker disabled
        outb(0x61, gate);
        outb(0x43, 0xB0); // Ch2, lobyte/hibyte, mode 0 (interrupt on terminal count)
        outb(0x42, (11932u16 & 0xFF) as u8);
        outb(0x42, (11932u16 >> 8) as u8);

        // Reset Ch2 gate low->high to latch reload cleanly
        outb(0x61, gate & !0x01);
        outb(0x61, gate | 0x01);

        lapic_write(LAPIC_REG_TIMER_INIT, 0xFFFF_FFFF);

        // Wait bounded cycles for PIT Ch2 OUT2 (bit 5 of port 0x61)
        let mut spins = 0u32;
        while (inb(0x61) & 0x20) == 0 {
            spins += 1;
            if spins >= 2_500_000 {
                break;
            }
            core::hint::spin_loop();
        }

        let remaining = lapic_read(LAPIC_REG_TIMER_CUR);
        lapic_write(LAPIC_REG_TIMER_INIT, 0);

        if spins < 2_500_000 && remaining < 0xFFFF_FFFF {
            let ticks_10ms = 0xFFFF_FFFFu32.saturating_sub(remaining);
            let ticks_2ms = ticks_10ms / 5;
            return ticks_2ms.clamp(10_000, 2_000_000);
        }
    }
    DEFAULT_2MS_TICKS
}

/// Configures Local APIC SVR, TPR, and ~2 ms periodic timer on the calling CPU core.
pub fn enable_lapic_on_core() {
    if !apic_is_initialized() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let base_msr = rdmsr(IA32_APIC_BASE_MSR);
        if (base_msr & APIC_BASE_ENABLE) == 0 {
            wrmsr(IA32_APIC_BASE_MSR, base_msr | APIC_BASE_ENABLE);
        }
        lapic_write(LAPIC_REG_TPR, 0);
        lapic_write(LAPIC_REG_ESR, 0);
        lapic_write(LAPIC_REG_SVR, 0x100 | (LAPIC_SPURIOUS_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_DIV, LAPIC_DIV_BY_16);
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LAPIC_TIMER_PERIODIC | (LAPIC_TIMER_VECTOR as u32),
        );
        lapic_write(
            LAPIC_REG_TIMER_INIT,
            LAPIC_2MS_INIT_COUNT.load(Ordering::Acquire),
        );
    }
}

/// Initializes the BSP Local APIC MMIO mapping, calibrates the ~2 ms preemption timer,
/// masks legacy 8259A PIC IRQ0 so vector `0x20` belongs exclusively to LAPIC timers,
/// and starts the BSP periodic timer.
pub fn init_bsp_apic() -> u32 {
    let mut lapic_phys = 0xFEE0_0000u64;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let msr = rdmsr(IA32_APIC_BASE_MSR);
        if (msr & APIC_BASE_ENABLE) == 0 {
            wrmsr(IA32_APIC_BASE_MSR, msr | APIC_BASE_ENABLE);
        }
        let detected = msr & APIC_BASE_ADDR_MASK;
        if detected != 0 {
            lapic_phys = detected;
        }
    }

    let virt = hhdm_offset().saturating_add(lapic_phys);
    let kspace = AddressSpace::kernel_active();
    if kspace.translate(virt).is_none() {
        let _ = kspace.map_4k(
            virt,
            lapic_phys,
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
        );
    }

    LAPIC_VIRT_BASE.store(virt, Ordering::Release);
    APIC_READY.store(true, Ordering::Release);

    let ticks_2ms = calibrate_lapic_timer_2ms();
    LAPIC_2MS_INIT_COUNT.store(ticks_2ms, Ordering::Release);

    // Mask legacy PIT IRQ0 on master 8259A PIC (keep IRQ1 keyboard + IRQ2 cascade unmasked).
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let mask = inb(0x21);
        outb(0x21, mask | 0x01);
    }

    enable_lapic_on_core();
    ticks_2ms
}

/// Sends a fixed hardware IPI with `vector` to `dest_apic_id`.
pub fn send_ipi(dest_apic_id: u32, vector: u8) {
    if !apic_is_initialized() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        // Wait briefly for any prior ICR delivery in flight
        for _ in 0..10_000 {
            if (lapic_read(LAPIC_REG_ICR_LO) & (1 << 12)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        fence(Ordering::SeqCst);
        lapic_write(LAPIC_REG_ICR_HI, (dest_apic_id & 0xFF) << 24);
        // Delivery Mode = 000 (Fixed), Level = 1 (Assert), Trigger = 0 (Edge)
        lapic_write(LAPIC_REG_ICR_LO, (1 << 14) | (vector as u32));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (dest_apic_id, vector);
}

/// Executes any pending TLB shootdown invalidation queued for the calling core and
/// increments the atomic acknowledgement counter.
///
/// Safe to invoke from IPI `0xF0` ISR, LAPIC timer ISR, or inside `IF=0` spinlocks.
#[inline]
pub fn process_local_tlb_shootdown() {
    let cpu = crate::arch::smp::current_cpu();
    if !cpu.tlb_flush_pending.swap(false, Ordering::AcqRel) {
        return;
    }

    let cr3 = SHOOTDOWN_SLOT.target_cr3.load(Ordering::Acquire);
    let pcid = SHOOTDOWN_SLOT.target_pcid.load(Ordering::Acquire);
    let vaddr = SHOOTDOWN_SLOT.target_vaddr.load(Ordering::Acquire);

    if vaddr == u64::MAX {
        if pcid != 0 && pcid_is_active() {
            invpcid_single_context(pcid);
        } else {
            let active = read_cr3();
            let target_base = cr3 & 0x000F_FFFF_FFFF_F000;
            if target_base == 0 || active == target_base {
                flush_tlb_all();
            }
        }
    } else if pcid != 0 && pcid_is_active() {
        invpcid_single_addr(pcid, vaddr);
    } else {
        let active = read_cr3();
        let target_base = cr3 & 0x000F_FFFF_FFFF_F000;
        if target_base == 0 || active == target_base {
            invlpg(vaddr);
        }
    }

    cpu.shootdown_ack_count.fetch_add(1, Ordering::Relaxed);
    SHOOTDOWN_SLOT.ack_count.fetch_add(1, Ordering::AcqRel);
}

/// Broadcasts a hardware IPI TLB shootdown (`0xF0`) for `(target_cr3, target_pcid, target_vaddr)`
/// to all other online cores and waits for their atomic acknowledgement counters.
pub fn broadcast_tlb_shootdown(target_cr3: u64, target_pcid: u16, target_vaddr: u64) {
    if !apic_is_initialized() || crate::arch::smp::online_cpu_count() <= 1 {
        return;
    }

    // Acquire shootdown serializer while servicing any incoming remote shootdown to avoid deadlocks.
    while SHOOTDOWN_SLOT
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        process_local_tlb_shootdown();
        core::hint::spin_loop();
    }

    let my_cpu = crate::arch::smp::current_cpu_id() as usize;
    let total = crate::arch::smp::total_cpu_count().min(crate::arch::smp::MAX_CPUS);

    SHOOTDOWN_SLOT.target_cr3.store(target_cr3, Ordering::Release);
    SHOOTDOWN_SLOT.target_pcid.store(target_pcid, Ordering::Release);
    SHOOTDOWN_SLOT.target_vaddr.store(target_vaddr, Ordering::Release);
    SHOOTDOWN_SLOT.ack_count.store(0, Ordering::Release);
    SHOOTDOWN_SLOT.generation.fetch_add(1, Ordering::AcqRel);

    let mut expected = 0u32;
    let mut target_apics = [0u32; crate::arch::smp::MAX_CPUS];
    for idx in 0..total {
        if idx == my_cpu {
            continue;
        }
        if let Some(lapic_id) = crate::arch::smp::mark_peer_tlb_flush_if_online(idx) {
            target_apics[expected as usize] = lapic_id;
            expected += 1;
        }
    }

    SHOOTDOWN_SLOT.expected_acks.store(expected, Ordering::Release);
    fence(Ordering::SeqCst);

    for i in 0..(expected as usize) {
        send_ipi(target_apics[i], IPI_TLB_SHOOTDOWN_VECTOR);
    }

    // Bounded wait on atomic acknowledgement counter
    if expected > 0 {
        for _ in 0..1_000_000 {
            if SHOOTDOWN_SLOT.ack_count.load(Ordering::Acquire) >= expected {
                break;
            }
            core::hint::spin_loop();
        }
    }

    SHOOTDOWN_SLOT.lock.store(false, Ordering::Release);
}

pub fn shootdown_generation() -> u64 {
    SHOOTDOWN_SLOT.generation.load(Ordering::Acquire)
}
