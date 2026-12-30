//! x86_64 4-Level Paging (PML4 -> PDPT -> PD -> PT) with Per-Domain CR3 Isolation,
//! Hardware PCID / INVPCID Acceleration, and 2 MiB / 1 GiB Huge Pages.

#![allow(unused_imports, unused_variables, dead_code, unused_assignments)]
use crate::mm::frame::{alloc_frame, hhdm_offset};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

pub const FLAG_PRESENT: u64 = 1 << 0;
pub const FLAG_WRITABLE: u64 = 1 << 1;
pub const FLAG_USER: u64 = 1 << 2;
pub const FLAG_WRITE_THROUGH: u64 = 1 << 3;
pub const FLAG_CACHE_DISABLE: u64 = 1 << 4;
pub const FLAG_PAT: u64 = 1 << 7;
/// Page Size bit in a PD entry (`PDE_PS = 1 << 7`) enabling 2 MiB huge-page translation.
pub const FLAG_HUGE_2M: u64 = 1 << 7;
/// Page Size bit in a PDPT entry (`PDPT_PS = 1 << 7`) enabling 1 GiB huge-page translation.
pub const FLAG_HUGE_1G: u64 = 1 << 7;
/// PAT bit inside a 2 MiB PDE / 1 GiB PDPTE (relocated to bit 12 because bit 7 holds PS).
pub const FLAG_PAT_2M: u64 = 1 << 12;
pub const FLAG_PAT_1G: u64 = 1 << 12;
/// PAT index 4 (`PAT=1, PCD=0, PWT=0`) programmed to Write-Combining (`0x01`) by `init_pat_wc()`.
pub const FLAG_WRITE_COMBINING: u64 = FLAG_PAT;
/// Software-defined PTE/PDE bit marking borrowed frames (e.g. zero-copy grants / shared MMIO)
/// so peer address-space teardown never double-frees owner physical frames.
pub const FLAG_BORROWED: u64 = 1 << 9;
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;

/// CR3 bit 63 (`NO_FLUSH`): suppresses TLB invalidation on CR3 load when `CR4.PCIDE == 1`.
pub const CR3_NO_FLUSH: u64 = 1 << 63;
/// Mask extracting the 12-bit Process-Context Identifier (`1..=4095` for user domains).
pub const CR3_PCID_MASK: u64 = 0x0000_0000_0000_0FFF;
/// `CR4.PCIDE` (bit 17): enables hardware PCID tagging of TLB entries.
pub const CR4_PCIDE: u64 = 1 << 17;

/// 2 MiB huge-page span and physical/virtual alignment masks.
pub const HUGE_PAGE_2M: u64 = 2 * 1024 * 1024;
pub const HUGE_2M_MASK: u64 = 0x000F_FFFF_FFE0_0000;
pub const HUGE_2M_OFFSET_MASK: u64 = HUGE_PAGE_2M - 1;

/// 1 GiB huge-page span and physical/virtual alignment masks.
pub const HUGE_PAGE_1G: u64 = 1024 * 1024 * 1024;
pub const HUGE_1G_MASK: u64 = 0x000F_FFFF_C000_0000;
pub const HUGE_1G_OFFSET_MASK: u64 = HUGE_PAGE_1G - 1;

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const IA32_PAT_MSR: u32 = 0x277;

const INVPCID_SINGLE_ADDR: u64 = 0;
const INVPCID_SINGLE_CONTEXT: u64 = 1;
const INVPCID_ALL_INCL_GLOBAL: u64 = 2;

static PAT_WC_ACTIVE: AtomicBool = AtomicBool::new(false);
static PCID_ENABLED: AtomicBool = AtomicBool::new(false);
static INVPCID_ENABLED: AtomicBool = AtomicBool::new(false);
static PAGE_1G_ENABLED: AtomicBool = AtomicBool::new(false);
static NEXT_PCID: AtomicU16 = AtomicU16::new(1);
static PCID_WRAP_COUNT: AtomicU64 = AtomicU64::new(0);

/// Hardware paging capability summary detected at boot via CPUID.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PagingHardwareCaps {
    pub pcid_supported: bool,
    pub pcid_active: bool,
    pub invpcid_supported: bool,
    pub invpcid_active: bool,
    pub huge_pages_2m: bool,
    pub page_1g_supported: bool,
    pub page_1g_active: bool,
}

impl PagingHardwareCaps {
    pub const FALLBACK: Self = Self {
        pcid_supported: false,
        pcid_active: false,
        invpcid_supported: false,
        invpcid_active: false,
        huge_pages_2m: true,
        page_1g_supported: false,
        page_1g_active: false,
    };
}

/// Statistics returned by mixed 1 GiB / 2 MiB / 4 KiB region mapping helpers.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct HugeMapStats {
    pub pages_1g: usize,
    pub pages_2m: usize,
    pub pages_4k: usize,
}

#[repr(C, align(16))]
struct InvpcidDescriptor {
    pcid: u64,
    addr: u64,
}

/// Programs `IA32_PAT` entry PA4 (bits 39:32) to Write-Combining (`0x01`),
/// preserving all other reset default memory-type entries (PA0..PA3, PA5..PA7).
pub fn init_pat_wc() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        if max_std >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
            // CPUID.01H:EDX[16] indicates PAT MSR support.
            if (leaf1.edx & (1 << 16)) != 0 {
                let pat = crate::arch::cpu::rdmsr(IA32_PAT_MSR);
                let new_pat = (pat & !(0xFFu64 << 32)) | (0x01u64 << 32);
                crate::arch::cpu::wrmsr(IA32_PAT_MSR, new_pat);
                PAT_WC_ACTIVE.store(true, Ordering::Release);
            }
        }
    }
}

/// Detects CPUID `01H:ECX[17]` (`PCID`), `07H:EBX[10]` (`INVPCID`), and
/// `8000_0001H:EDX[26]` (`Page1GB`), enables `CR4.PCIDE` when supported, and
/// safely falls back to full `CR3` flushing + 2 MiB/4 KiB paging on QEMU TCG.
pub fn init_pcid_and_huge_pages() -> PagingHardwareCaps {
    let mut caps = PagingHardwareCaps::FALLBACK;

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        if max_std >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
            caps.pcid_supported = (leaf1.ecx & (1 << 17)) != 0;
        }
        if max_std >= 7 {
            let leaf7 = core::arch::x86_64::__cpuid_count(0x0000_0007, 0);
            caps.invpcid_supported = (leaf7.ebx & (1 << 10)) != 0;
        }

        let max_ext = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        if max_ext >= 0x8000_0001 {
            let ext1 = core::arch::x86_64::__cpuid(0x8000_0001);
            caps.page_1g_supported = (ext1.edx & (1 << 26)) != 0;
            caps.page_1g_active = caps.page_1g_supported;
        }

        if caps.pcid_supported {
            // Intel SDM Vol. 3A 4.10.1: CR3[11:0] must be 0 when setting CR4.PCIDE 0 -> 1.
            let mut raw_cr3: u64;
            core::arch::asm!("mov {}, cr3", out(reg) raw_cr3, options(nomem, nostack));
            if (raw_cr3 & CR3_PCID_MASK) != 0 {
                let clean_cr3 = raw_cr3 & ADDR_MASK;
                core::arch::asm!("mov cr3, {}", in(reg) clean_cr3, options(nostack, preserves_flags));
            }
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            if (cr4 & CR4_PCIDE) == 0 {
                cr4 |= CR4_PCIDE;
                core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
            }
            caps.pcid_active = true;
            caps.invpcid_active = caps.invpcid_supported;
        }
    }

    PCID_ENABLED.store(caps.pcid_active, Ordering::Release);
    INVPCID_ENABLED.store(caps.invpcid_active, Ordering::Release);
    PAGE_1G_ENABLED.store(caps.page_1g_active, Ordering::Release);
    caps
}

#[inline(always)]
pub fn pcid_is_active() -> bool {
    PCID_ENABLED.load(Ordering::Acquire)
}

#[inline(always)]
pub fn invpcid_is_active() -> bool {
    INVPCID_ENABLED.load(Ordering::Acquire)
}

#[inline(always)]
pub fn page_1g_is_active() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // ARMv8-A 4 KiB translation granule natively supports 1 GiB Level-1 blocks.
        true
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        PAGE_1G_ENABLED.load(Ordering::Acquire)
    }
}

/// Mirrors BSP's `CR4.PCIDE` and `IA32_PAT` Write-Combining state onto an AP core
/// before the AP loads any PCID-tagged `CR3` register.
pub fn enable_pcid_and_pat_on_ap() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        let has_pcid = if max_std >= 1 {
            (core::arch::x86_64::__cpuid(0x0000_0001).ecx & (1 << 17)) != 0
        } else {
            false
        };
        if pcid_is_active() && has_pcid {
            let mut raw_cr3: u64;
            core::arch::asm!("mov {}, cr3", out(reg) raw_cr3, options(nomem, nostack));
            if (raw_cr3 & CR3_PCID_MASK) != 0 {
                let clean = raw_cr3 & ADDR_MASK;
                core::arch::asm!("mov cr3, {}", in(reg) clean, options(nostack, preserves_flags));
            }
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            if (cr4 & CR4_PCIDE) == 0 {
                cr4 |= CR4_PCIDE;
                core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
            }
        }
        init_pat_wc();
    }
}

/// Allocates a deterministic non-zero 12-bit PCID (`1..=4095`) for a Ring-3 domain.
/// PCID `0` is reserved strictly for kernel/boot context.
pub fn alloc_pcid() -> u16 {
    loop {
        let cur = NEXT_PCID.load(Ordering::Acquire);
        let assigned = if cur == 0 || cur > 4095 { 1 } else { cur };
        let next = if assigned >= 4095 { 1 } else { assigned + 1 };
        if NEXT_PCID
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if assigned >= 4095 {
                PCID_WRAP_COUNT.fetch_add(1, Ordering::Relaxed);
                flush_tlb_all();
            }
            return assigned;
        }
    }
}

/// Builds a `CR3` register value encoding `pml4_phys`, optional 12-bit `pcid`, and
/// bit 63 (`CR3_NO_FLUSH`) when hardware PCID is active. Safely returns pure `pml4_phys`
/// on QEMU TCG / CPUs without `CR4.PCIDE`.
#[inline(always)]
pub fn build_cr3_value(pml4_phys: u64, pcid: u16, no_flush: bool) -> u64 {
    let base = pml4_phys & ADDR_MASK;
    if base == 0 {
        return 0;
    }
    if pcid_is_active() {
        let tag = (pcid as u64) & CR3_PCID_MASK;
        let nf = if no_flush && tag != 0 {
            CR3_NO_FLUSH
        } else {
            0
        };
        base | tag | nf
    } else {
        base
    }
}

/// Loads `CR3` with optional PCID and `NO_FLUSH` tagging, falling back to full TLB flush
/// when `CR4.PCIDE` is inactive.
#[inline(always)]
pub fn switch_cr3(pml4_phys: u64, pcid: u16, no_flush: bool) {
    let target = build_cr3_value(pml4_phys, pcid, no_flush);
    if target == 0 {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let mut cur: u64;
        core::arch::asm!("mov {}, cr3", out(reg) cur, options(nomem, nostack));
        if (cur << 1) != (target << 1) {
            core::arch::asm!("mov cr3, {}", in(reg) target, options(nostack, preserves_flags));
        }
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        let _ = target;
        crate::arch::aarch64::paging::switch_root_table(pml4_phys, pcid, no_flush);
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    let _ = target;
}

/// Returns `FLAG_WRITE_COMBINING` (PAT4) for 4 KiB PTEs if active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags() -> u64 {
    if PAT_WC_ACTIVE.load(Ordering::Acquire) {
        FLAG_WRITE_COMBINING
    } else {
        FLAG_WRITE_THROUGH
    }
}

/// Returns `FLAG_PAT_2M` (bit 12, PAT4) for 2 MiB PDEs if active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags_2m() -> u64 {
    if PAT_WC_ACTIVE.load(Ordering::Acquire) {
        FLAG_PAT_2M
    } else {
        FLAG_WRITE_THROUGH
    }
}

/// Returns `FLAG_PAT_1G` (bit 12, PAT4) for 1 GiB PDPTEs if active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags_1g() -> u64 {
    if PAT_WC_ACTIVE.load(Ordering::Acquire) {
        FLAG_PAT_1G
    } else {
        FLAG_WRITE_THROUGH
    }
}

/// Returns `true` iff `addr` is strictly 2 MiB aligned.
#[inline(always)]
pub const fn is_2m_aligned(addr: u64) -> bool {
    (addr & HUGE_2M_OFFSET_MASK) == 0
}

/// Returns `true` iff `addr` is strictly 1 GiB aligned.
#[inline(always)]
pub const fn is_1g_aligned(addr: u64) -> bool {
    (addr & HUGE_1G_OFFSET_MASK) == 0
}

#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [u64; 512],
}

#[derive(Copy, Clone)]
pub struct AddressSpace {
    pub pml4_phys: u64,
    pub pcid: u16,
}

impl AddressSpace {
    pub const EMPTY: Self = Self {
        pml4_phys: 0,
        pcid: 0,
    };

    #[inline(always)]
    pub fn cr3_value(&self, no_flush: bool) -> u64 {
        build_cr3_value(self.pml4_phys, self.pcid, no_flush)
    }
}

#[inline(always)]
pub fn read_cr3() -> u64 {
    let mut cr3: u64 = 0;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        cr3 = crate::arch::aarch64::paging::read_ttbr0();
    }
    cr3 & ADDR_MASK
}

#[inline(always)]
pub fn invlpg(vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        crate::arch::aarch64::paging::flush_page(vaddr);
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    let _ = vaddr;
}

/// Issues `invpcid rax, oword ptr [rcx]` via raw instruction bytes so baseline
/// `x86_64-unknown-none` builds without `-C target-feature=+invpcid` still assemble cleanly.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
unsafe fn exec_invpcid(kind: u64, desc: &InvpcidDescriptor) {
    unsafe {
        core::arch::asm!(
            ".byte 0x66, 0x0f, 0x38, 0x82, 0x01",
            in("rax") kind,
            in("rcx") desc as *const InvpcidDescriptor,
            options(readonly, preserves_flags)
        );
    }
}

/// Executes `INVPCID` type 0 (individual-address) for `(pcid, vaddr)` when hardware
/// supports both `PCID` and `INVPCID`; otherwise falls back to `invlpg(vaddr)`.
#[inline(always)]
pub fn invpcid_single_addr(pcid: u16, vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if pcid_is_active() && invpcid_is_active() {
            let desc = InvpcidDescriptor {
                pcid: (pcid as u64) & CR3_PCID_MASK,
                addr: vaddr,
            };
            exec_invpcid(INVPCID_SINGLE_ADDR, &desc);
            return;
        }
    }
    let _ = pcid;
    invlpg(vaddr);
}

/// Executes `INVPCID` type 1 (single-context) for `pcid`, falling back to full `CR3`
/// reload when `INVPCID` is unavailable.
#[inline(always)]
pub fn invpcid_single_context(pcid: u16) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if pcid_is_active() && invpcid_is_active() {
            let desc = InvpcidDescriptor {
                pcid: (pcid as u64) & CR3_PCID_MASK,
                addr: 0,
            };
            exec_invpcid(INVPCID_SINGLE_CONTEXT, &desc);
            return;
        }
        let cr3 = read_cr3();
        core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        crate::arch::aarch64::paging::flush_asid(pcid);
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    let _ = pcid;
}

/// Flushes all TLB contexts (using `INVPCID` type 2 when available, else `CR3` reload).
#[inline(always)]
pub fn flush_tlb_all() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if pcid_is_active() && invpcid_is_active() {
            let desc = InvpcidDescriptor { pcid: 0, addr: 0 };
            exec_invpcid(INVPCID_ALL_INCL_GLOBAL, &desc);
            return;
        }
        let cr3 = read_cr3();
        core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        crate::arch::aarch64::paging::flush_all();
    }
}

/// Converts portable `FLAG_*` bitmasks passed by kernel callers into HAL [`PageFlags`].
#[inline(always)]
pub fn raw_flags_to_page_flags(flags: u64, force_2m: bool, force_1g: bool) -> crate::hal::PageFlags {
    use crate::hal::PageFlags;
    let mut pf = PageFlags::EMPTY;
    if (flags & FLAG_PRESENT) != 0 {
        pf = pf.union(PageFlags::PRESENT).union(PageFlags::READ);
    }
    if (flags & FLAG_WRITABLE) != 0 {
        pf = pf.union(PageFlags::WRITE);
    }
    if (flags & FLAG_USER) != 0 {
        pf = pf.union(PageFlags::USER);
    }
    if (flags & FLAG_NO_EXECUTE) == 0 {
        pf = pf.union(PageFlags::EXEC);
    }
    if (flags & FLAG_CACHE_DISABLE) != 0 {
        pf = pf.union(PageFlags::DEVICE);
    }
    if (flags & FLAG_WRITE_THROUGH) != 0 {
        pf = pf.union(PageFlags::WRITE_THROUGH);
    }
    if force_1g {
        pf = pf.union(PageFlags::HUGE_1G);
        if (flags & FLAG_PAT_1G) != 0 {
            pf = pf.union(PageFlags::WRITE_COMBINING);
        }
    } else if force_2m {
        pf = pf.union(PageFlags::HUGE_2M);
        if (flags & FLAG_PAT_2M) != 0 {
            pf = pf.union(PageFlags::WRITE_COMBINING);
        }
    } else if (flags & FLAG_WRITE_COMBINING) != 0 {
        pf = pf.union(PageFlags::WRITE_COMBINING);
    }
    if (flags & FLAG_BORROWED) != 0 {
        pf = pf.union(PageFlags::BORROWED);
    }
    pf
}

/// Encodes architecture-independent `FLAG_*` bits into the active architecture's native
/// PTE or block descriptor flags via [`crate::hal::MmuHal::translate_flags`].
#[inline(always)]
pub fn encode_leaf_flags(flags: u64, force_2m: bool, force_1g: bool) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let pf = raw_flags_to_page_flags(flags, force_2m, force_1g);
        <crate::hal::ActiveHal as crate::hal::MmuHal>::translate_flags(pf)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let mut out = flags | FLAG_PRESENT;
        if force_2m {
            out |= FLAG_HUGE_2M;
        }
        if force_1g {
            out |= FLAG_HUGE_1G;
        }
        out
    }
}

#[inline(always)]
fn entry_is_present(entry: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        (entry & crate::arch::aarch64::paging::DESC_VALID) != 0
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        (entry & FLAG_PRESENT) != 0
    }
}

#[inline(always)]
fn entry_is_block(entry: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // Level 1 (1 GiB) and Level 2 (2 MiB) block descriptors have bits [1:0] == 0b01.
        (entry & 0b11) == crate::arch::aarch64::paging::DESC_VALID
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        (entry & FLAG_HUGE_2M) != 0
    }
}

#[inline(always)]
fn entry_should_free_leaf(entry: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let is_valid = (entry & crate::arch::aarch64::paging::DESC_VALID) != 0;
        let attr_idx = (entry >> 2) & 0x7;
        let is_device = attr_idx == 1;
        let is_borrowed = (entry & crate::arch::aarch64::paging::DESC_SW_BORROWED) != 0;
        is_valid && !is_device && !is_borrowed
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        (entry & FLAG_PRESENT) != 0 && (entry & (FLAG_CACHE_DISABLE | FLAG_BORROWED)) == 0
    }
}

impl AddressSpace {
    pub fn kernel_active() -> Self {
        Self {
            pml4_phys: read_cr3(),
            pcid: 0,
        }
    }

    /// Selects the active kernel root translation table for `virt`:
    /// on AArch64, higher-half addresses (`>= 0xFFFF_0000_0000_0000`) use `TTBR1_EL1`
    /// while lower-half addresses use `TTBR0_EL1`; on `x86_64`, `CR3` covers both halves.
    pub fn kernel_for_vaddr(virt: u64) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if virt >= 0xFFFF_0000_0000_0000 {
                return Self {
                    pml4_phys: crate::arch::aarch64::paging::read_ttbr1(),
                    pcid: 0,
                };
            }
        }
        let _ = virt;
        Self::kernel_active()
    }

    #[inline(always)]
    fn is_active_root(&self) -> bool {
        if self.pml4_phys == read_cr3() {
            return true;
        }
        #[cfg(target_arch = "aarch64")]
        {
            if self.pml4_phys == crate::arch::aarch64::paging::read_ttbr1() {
                return true;
            }
        }
        false
    }

    /// Creates a new unprivileged isolated address space (`CR3` on x86_64 copying upper-half
    /// kernel mappings `256..512`; `TTBR0_EL1` on AArch64 cleanly zeroed across `0..512` since
    /// the kernel & HHDM reside permanently in `TTBR1_EL1`), tagged with an ASID/PCID.
    pub fn new_user_isolated() -> Option<Self> {
        let new_pml4_phys = alloc_frame()?;
        let hhdm = hhdm_offset();

        #[cfg(target_arch = "aarch64")]
        unsafe {
            let dst = &mut *((hhdm + new_pml4_phys) as *mut PageTable);
            for i in 0..512 {
                dst.entries[i] = 0;
            }
        }

        #[cfg(not(target_arch = "aarch64"))]
        unsafe {
            let active_pml4_phys = read_cr3();
            let src = &*((hhdm + active_pml4_phys) as *const PageTable);
            let dst = &mut *((hhdm + new_pml4_phys) as *mut PageTable);
            for i in 0..256 {
                dst.entries[i] = 0;
            }
            for i in 256..512 {
                dst.entries[i] = src.entries[i];
            }
        }

        Some(Self {
            pml4_phys: new_pml4_phys,
            pcid: alloc_pcid(),
        })
    }

    /// Maps a 4 KiB virtual page to `phys` with architecture-translated paging flags.
    pub fn map_4k(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };
        let leaf_flags = encode_leaf_flags(flags | FLAG_PRESENT, false, false);

        unsafe {
            let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
            let pdpt_phys =
                Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags, 0)?;
            let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
            let pd_phys =
                Self::ensure_next_table(&mut pdpt.entries[pdpt_idx], intermediate_flags, 1)?;
            let pd = &mut *((hhdm + pd_phys) as *mut PageTable);
            let pt_phys =
                Self::ensure_next_table(&mut pd.entries[pd_idx], intermediate_flags, 2)?;
            let pt = &mut *((hhdm + pt_phys) as *mut PageTable);
            let leaf_phys = if (flags & FLAG_USER) != 0 && (flags & FLAG_CACHE_DISABLE) == 0 {
                crate::proc::enclave_protect_phys_page(phys & ADDR_MASK)
            } else {
                phys & ADDR_MASK
            };
            pt.entries[pt_idx] = leaf_phys | leaf_flags;
        }
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        Ok(())
    }

    /// Maps a 2 MiB huge page / ARM64 L2 block after validating strict 2 MiB alignment.
    pub fn map_2m(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        if !is_2m_aligned(virt) || !is_2m_aligned(phys) {
            return Err(());
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };

        let leaf_flags = encode_leaf_flags(flags | FLAG_PRESENT, true, false);
        let leaf_phys = if (flags & FLAG_CACHE_DISABLE) == 0 && (flags & FLAG_USER) != 0 {
            crate::proc::enclave_protect_phys_page(phys & HUGE_2M_MASK)
        } else {
            phys & HUGE_2M_MASK
        };

        unsafe {
            let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
            let pdpt_phys =
                Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags, 0)?;
            let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
            let pd_phys =
                Self::ensure_next_table(&mut pdpt.entries[pdpt_idx], intermediate_flags, 1)?;
            let pd = &mut *((hhdm + pd_phys) as *mut PageTable);
            pd.entries[pd_idx] = (leaf_phys & HUGE_2M_MASK) | leaf_flags;
        }
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        Ok(())
    }

    /// Maps a 1 GiB huge page / ARM64 L1 block after verifying hardware support
    /// and strict 1 GiB virtual/physical alignment.
    pub fn map_1g(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        if !page_1g_is_active() || !is_1g_aligned(virt) || !is_1g_aligned(phys) {
            return Err(());
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };

        let leaf_flags = encode_leaf_flags(flags | FLAG_PRESENT, false, true);
        let leaf_phys = if (flags & FLAG_CACHE_DISABLE) == 0 && (flags & FLAG_USER) != 0 {
            crate::proc::enclave_protect_phys_page(phys & HUGE_1G_MASK)
        } else {
            phys & HUGE_1G_MASK
        };

        unsafe {
            let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
            let pdpt_phys =
                Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags, 0)?;
            let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
            pdpt.entries[pdpt_idx] = (leaf_phys & HUGE_1G_MASK) | leaf_flags;
        }
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        Ok(())
    }

    /// Unmaps a single 4 KiB leaf entry, invalidating TLB / `INVPCID` for this domain.
    /// Returns the unmapped entry's raw physical base (masked) if it was present.
    pub fn unmap_4k(&self, virt: u64) -> Option<u64> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        let old_phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if !entry_is_present(e4) {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if !entry_is_present(e3) || entry_is_block(e3) {
                return None;
            }
            let pd = &*((hhdm + (e3 & ADDR_MASK)) as *const PageTable);
            let e2 = pd.entries[pd_idx];
            if !entry_is_present(e2) || entry_is_block(e2) {
                return None;
            }
            let pt = &mut *((hhdm + (e2 & ADDR_MASK)) as *mut PageTable);
            let e1 = pt.entries[pt_idx];
            if !entry_is_present(e1) {
                return None;
            }
            pt.entries[pt_idx] = 0;
            let sev_mask = crate::proc::enclave_sev_mask();
            (e1 & ADDR_MASK) & !sev_mask
        };
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::hal::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(old_phys)
    }

    /// Updates the paging permission flags of an existing mapped 4 KiB page while preserving its
    /// physical frame address (including any active SEV encryption bit), invalidating local and
    /// remote TLBs via `INVLPG` / `INVPCID` + IPI shootdown.
    pub fn protect_4k(&self, virt: u64, new_flags: u64) -> Option<u64> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        let leaf_flags = encode_leaf_flags(new_flags | FLAG_PRESENT, false, false);

        let phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if !entry_is_present(e4) {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if !entry_is_present(e3) || entry_is_block(e3) {
                return None;
            }
            let pd = &*((hhdm + (e3 & ADDR_MASK)) as *const PageTable);
            let e2 = pd.entries[pd_idx];
            if !entry_is_present(e2) || entry_is_block(e2) {
                return None;
            }
            let pt = &mut *((hhdm + (e2 & ADDR_MASK)) as *mut PageTable);
            let e1 = pt.entries[pt_idx];
            if !entry_is_present(e1) {
                return None;
            }
            let frame_bits = e1 & ADDR_MASK;
            pt.entries[pt_idx] = frame_bits | leaf_flags;
            let sev_mask = crate::proc::enclave_sev_mask();
            frame_bits & !sev_mask
        };
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::hal::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(phys)
    }

    /// Unmaps a single 2 MiB PDE huge-page entry, invalidating TLB / `INVPCID`.
    pub fn unmap_2m(&self, virt: u64) -> Option<u64> {
        if !is_2m_aligned(virt) {
            return None;
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;

        let old_phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if !entry_is_present(e4) {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if !entry_is_present(e3) || entry_is_block(e3) {
                return None;
            }
            let pd = &mut *((hhdm + (e3 & ADDR_MASK)) as *mut PageTable);
            let e2 = pd.entries[pd_idx];
            if !entry_is_present(e2) || !entry_is_block(e2) {
                return None;
            }
            pd.entries[pd_idx] = 0;
            let sev_mask = crate::proc::enclave_sev_mask();
            (e2 & HUGE_2M_MASK) & !sev_mask
        };
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::hal::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(old_phys)
    }

    /// Unmaps a single 1 GiB PDPT huge-page entry, invalidating TLB / `INVPCID`.
    pub fn unmap_1g(&self, virt: u64) -> Option<u64> {
        if !is_1g_aligned(virt) {
            return None;
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;

        let old_phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if !entry_is_present(e4) {
                return None;
            }
            let pdpt = &mut *((hhdm + (e4 & ADDR_MASK)) as *mut PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if !entry_is_present(e3) || !entry_is_block(e3) {
                return None;
            }
            pdpt.entries[pdpt_idx] = 0;
            let sev_mask = crate::proc::enclave_sev_mask();
            (e3 & HUGE_1G_MASK) & !sev_mask
        };
        if self.is_active_root() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::hal::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(old_phys)
    }

    /// Maps `[virt, virt + byte_len)` -> `[phys, phys + byte_len)`, promoting all
    /// mutually 2 MiB-aligned interior chunks to `map_2m` and handling unaligned edges
    /// via `map_4k`.
    pub fn map_region_2m_or_4k(
        &self,
        virt: u64,
        phys: u64,
        byte_len: u64,
        flags_4k: u64,
        flags_2m: u64,
    ) -> Result<HugeMapStats, ()> {
        let mut stats = HugeMapStats::default();
        let mut off = 0u64;
        while off < byte_len {
            let rem = byte_len - off;
            let cur_va = virt.checked_add(off).ok_or(())?;
            let cur_pa = phys.checked_add(off).ok_or(())?;
            if rem >= HUGE_PAGE_2M && is_2m_aligned(cur_va) && is_2m_aligned(cur_pa) {
                self.map_2m(cur_va, cur_pa, flags_2m)?;
                stats.pages_2m += 1;
                off += HUGE_PAGE_2M;
            } else {
                self.map_4k(cur_va, cur_pa, flags_4k)?;
                stats.pages_4k += 1;
                off += 4096;
            }
        }
        Ok(stats)
    }

    /// Maps `[virt, virt + byte_len)` -> `[phys, phys + byte_len)`, greedily promoting
    /// mutually 1 GiB-aligned chunks (when `Page1GB` is active), then 2 MiB chunks, and
    /// falling back cleanly to 4 KiB pages on unaligned edges or QEMU TCG.
    pub fn map_region_1g_2m_or_4k(
        &self,
        virt: u64,
        phys: u64,
        byte_len: u64,
        flags_4k: u64,
        flags_2m: u64,
        flags_1g: u64,
    ) -> Result<HugeMapStats, ()> {
        let use_1g = page_1g_is_active();
        let mut stats = HugeMapStats::default();
        let mut off = 0u64;
        while off < byte_len {
            let rem = byte_len - off;
            let cur_va = virt.checked_add(off).ok_or(())?;
            let cur_pa = phys.checked_add(off).ok_or(())?;
            if use_1g && rem >= HUGE_PAGE_1G && is_1g_aligned(cur_va) && is_1g_aligned(cur_pa) {
                self.map_1g(cur_va, cur_pa, flags_1g)?;
                stats.pages_1g += 1;
                off += HUGE_PAGE_1G;
            } else if rem >= HUGE_PAGE_2M && is_2m_aligned(cur_va) && is_2m_aligned(cur_pa) {
                self.map_2m(cur_va, cur_pa, flags_2m)?;
                stats.pages_2m += 1;
                off += HUGE_PAGE_2M;
            } else {
                self.map_4k(cur_va, cur_pa, flags_4k)?;
                stats.pages_4k += 1;
                off += 4096;
            }
        }
        Ok(stats)
    }

    unsafe fn ensure_next_table(entry: &mut u64, flags: u64, level: u8) -> Result<u64, ()> {
        #[cfg(target_arch = "aarch64")]
        {
            let _ = flags;
            let val = *entry;
            if (val & crate::arch::aarch64::paging::DESC_VALID) != 0 {
                if (level == 1 || level == 2) && entry_is_block(val) {
                    let frame = alloc_frame().ok_or(())?;
                    let tbl = &mut *((hhdm_offset() + frame) as *mut PageTable);
                    let attr = val & !ADDR_MASK;
                    if level == 1 {
                        let base = val & HUGE_1G_MASK;
                        for i in 0..512 {
                            tbl.entries[i] = (base + (i as u64) * HUGE_PAGE_2M) | attr;
                        }
                    } else {
                        let base = val & HUGE_2M_MASK;
                        let page_attr = attr | crate::arch::aarch64::paging::DESC_PAGE;
                        for i in 0..512 {
                            tbl.entries[i] = (base + (i as u64) * 4096) | page_attr;
                        }
                    }
                    *entry = (frame & ADDR_MASK) | crate::arch::aarch64::paging::DESC_TABLE;
                    return Ok(frame);
                }
                return Ok(val & ADDR_MASK);
            }
            let frame = alloc_frame().ok_or(())?;
            *entry = (frame & ADDR_MASK) | crate::arch::aarch64::paging::DESC_TABLE;
            return Ok(frame);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let val = *entry;
            if (val & FLAG_PRESENT) != 0 {
                if (level == 1 || level == 2) && (val & FLAG_HUGE_2M) != 0 {
                    let frame = alloc_frame().ok_or(())?;
                    let tbl = unsafe { &mut *((hhdm_offset() + frame) as *mut PageTable) };
                    let nx = val & FLAG_NO_EXECUTE;
                    let leaf_attr = (val & 0xFFF) & !FLAG_HUGE_2M;
                    if level == 1 {
                        let base = val & HUGE_1G_MASK;
                        for i in 0..512 {
                            tbl.entries[i] =
                                (base + (i as u64) * HUGE_PAGE_2M) | leaf_attr | nx | FLAG_HUGE_2M;
                        }
                    } else {
                        let base = val & HUGE_2M_MASK;
                        for i in 0..512 {
                            tbl.entries[i] = (base + (i as u64) * 4096) | leaf_attr | nx;
                        }
                    }
                    let tbl_flags = if (flags & FLAG_USER) != 0 {
                        FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
                    } else {
                        FLAG_PRESENT | FLAG_WRITABLE
                    };
                    *entry = (frame & ADDR_MASK) | tbl_flags;
                    return Ok(frame);
                }
                if (flags & FLAG_USER) != 0 {
                    *entry |= FLAG_USER | FLAG_WRITABLE;
                }
                return Ok(*entry & ADDR_MASK);
            }
            let frame = alloc_frame().ok_or(())?;
            *entry = (frame & ADDR_MASK) | flags | FLAG_PRESENT;
            Ok(frame)
        }
    }

    /// Translates a virtual address inside this address space to its mapped physical address.
    pub fn translate(&self, virt: u64) -> Option<u64> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if !entry_is_present(e4) {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if !entry_is_present(e3) {
                return None;
            }
            if entry_is_block(e3) {
                let sev_mask = crate::proc::enclave_sev_mask();
                return Some(((e3 & HUGE_1G_MASK) & !sev_mask) | (virt & HUGE_1G_OFFSET_MASK));
            }
            let pd = &*((hhdm + (e3 & ADDR_MASK)) as *const PageTable);
            let e2 = pd.entries[pd_idx];
            if !entry_is_present(e2) {
                return None;
            }
            if entry_is_block(e2) {
                let sev_mask = crate::proc::enclave_sev_mask();
                return Some(((e2 & HUGE_2M_MASK) & !sev_mask) | (virt & HUGE_2M_OFFSET_MASK));
            }
            let pt = &*((hhdm + (e2 & ADDR_MASK)) as *const PageTable);
            let e1 = pt.entries[pt_idx];
            if !entry_is_present(e1) {
                return None;
            }
            let sev_mask = crate::proc::enclave_sev_mask();
            Some(((e1 & ADDR_MASK) & !sev_mask) | (virt & 0xFFF))
        }
    }

    /// Reclaims all non-MMIO, non-borrowed physical leaf frames, intermediate page tables,
    /// and the user root table frame itself (`0..256` on x86_64; `0..512` in TTBR0 on AArch64).
    pub fn free_user_address_space(&self) {
        if self.pml4_phys == 0 {
            return;
        }
        let hhdm = hhdm_offset();
        let top_limit = if cfg!(target_arch = "aarch64") { 512 } else { 256 };
        unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            for i4 in 0..top_limit {
                let e4 = pml4.entries[i4];
                if !entry_is_present(e4) {
                    continue;
                }
                let pdpt_phys = e4 & ADDR_MASK;
                let pdpt = &*((hhdm + pdpt_phys) as *const PageTable);
                for i3 in 0..512 {
                    let e3 = pdpt.entries[i3];
                    if !entry_is_present(e3) || entry_is_block(e3) {
                        continue;
                    }
                    let pd_phys = e3 & ADDR_MASK;
                    let pd = &*((hhdm + pd_phys) as *const PageTable);
                    for i2 in 0..512 {
                        let e2 = pd.entries[i2];
                        if !entry_is_present(e2) || entry_is_block(e2) {
                            continue;
                        }
                        let pt_phys = e2 & ADDR_MASK;
                        let pt = &*((hhdm + pt_phys) as *const PageTable);
                        for i1 in 0..512 {
                            let e1 = pt.entries[i1];
                            if entry_should_free_leaf(e1) {
                                let sev_mask = crate::proc::enclave_sev_mask();
                                crate::mm::frame::free_frame((e1 & ADDR_MASK) & !sev_mask);
                            }
                        }
                        crate::mm::frame::free_frame(pt_phys);
                    }
                    crate::mm::frame::free_frame(pd_phys);
                }
                crate::mm::frame::free_frame(pdpt_phys);
            }
        }
        if self.pcid != 0 {
            invpcid_single_context(self.pcid);
            crate::hal::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, u64::MAX);
        }
        crate::mm::frame::free_frame(self.pml4_phys);
    }
}

/// Maps or upgrades the GOP framebuffer scanout region using 2 MiB Write-Combining huge pages
/// (falling back cleanly to 4 KiB pages on unaligned leading/trailing edges).
pub fn map_gop_framebuffer_2m(fb_virt: u64, fb_phys: u64, fb_bytes: u64) -> HugeMapStats {
    if fb_bytes == 0 || !is_2m_aligned(fb_virt) || !is_2m_aligned(fb_phys) {
        return HugeMapStats::default();
    }
    let kspace = AddressSpace::kernel_for_vaddr(fb_virt);
    let wc_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | write_combining_flags();
    let wc_2m = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_2M | write_combining_flags_2m();
    kspace
        .map_region_2m_or_4k(fb_virt, fb_phys, fb_bytes, wc_4k, wc_2m)
        .unwrap_or_default()
}

/// Maps a large HHDM direct-map span using 2 MiB huge pages where aligned (4 KiB edges).
pub fn map_hhdm_region_2m(phys_start: u64, byte_len: u64) -> HugeMapStats {
    if byte_len == 0 {
        return HugeMapStats::default();
    }
    let hhdm = hhdm_offset();
    let virt_start = hhdm.saturating_add(phys_start);
    let kspace = AddressSpace::kernel_for_vaddr(virt_start);
    let flags_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE;
    let flags_2m = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_2M;
    kspace
        .map_region_2m_or_4k(virt_start, phys_start, byte_len, flags_4k, flags_2m)
        .unwrap_or_default()
}

/// Maps a large HHDM direct-map span using 1 GiB huge pages when `CPUID Page1GB` is active,
/// transparently falling back to 2 MiB huge pages and 4 KiB pages on QEMU TCG / edges.
pub fn map_hhdm_region_1g(phys_start: u64, byte_len: u64) -> HugeMapStats {
    if byte_len == 0 {
        return HugeMapStats::default();
    }
    let hhdm = hhdm_offset();
    let virt_start = hhdm.saturating_add(phys_start);
    let kspace = AddressSpace::kernel_for_vaddr(virt_start);
    let flags_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE;
    let flags_2m = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_2M;
    let flags_1g = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_1G;
    kspace
        .map_region_1g_2m_or_4k(virt_start, phys_start, byte_len, flags_4k, flags_2m, flags_1g)
        .unwrap_or_default()
}

/// Maps a large static DMA pool into the target address space using 2 MiB huge pages
/// when aligned, with automatic 4 KiB fallback for smaller/unaligned spans.
pub fn map_dma_pool_2m(
    space: &AddressSpace,
    virt: u64,
    phys: u64,
    byte_len: u64,
    user_accessible: bool,
) -> Result<HugeMapStats, ()> {
    let base = FLAG_PRESENT
        | FLAG_WRITABLE
        | FLAG_NO_EXECUTE
        | FLAG_BORROWED
        | if user_accessible { FLAG_USER } else { 0 };
    space.map_region_2m_or_4k(virt, phys, byte_len, base, base | FLAG_HUGE_2M)
}

/// Maps a large physical pool using 1 GiB -> 2 MiB -> 4 KiB automatic huge-page promotion.
pub fn map_dma_pool_1g_or_2m(
    space: &AddressSpace,
    virt: u64,
    phys: u64,
    byte_len: u64,
    user_accessible: bool,
) -> Result<HugeMapStats, ()> {
    let base = FLAG_PRESENT
        | FLAG_WRITABLE
        | FLAG_NO_EXECUTE
        | FLAG_BORROWED
        | if user_accessible { FLAG_USER } else { 0 };
    space.map_region_1g_2m_or_4k(
        virt,
        phys,
        byte_len,
        base,
        base | FLAG_HUGE_2M,
        base | FLAG_HUGE_1G,
    )
}

/// Ensures `[phys, phys + byte_len)` is mapped in the kernel HHDM with Device/uncacheable
/// RW+NX attributes (handling high PCIe MMIO BARs above the boot-mapped range dynamically).
pub fn ensure_hhdm_mmio_mapped(phys: u64, byte_len: u64) -> Result<u64, &'static str> {
    if phys == 0 || byte_len == 0 {
        return Err("Invalid MMIO BAR range");
    }
    let hhdm = hhdm_offset();
    let start_pa = phys & !0xFFF;
    let end_pa = phys
        .saturating_add(byte_len.max(4096))
        .saturating_add(0xFFF)
        & !0xFFF;
    let virt_base = hhdm.saturating_add(start_pa);
    let kspace = AddressSpace::kernel_for_vaddr(virt_base);
    let mmio_flags = FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE;
    let mut pa = start_pa;
    while pa < end_pa {
        let va = hhdm.saturating_add(pa);
        if kspace.translate(va).is_none() {
            kspace
                .map_4k(va, pa, mmio_flags)
                .map_err(|_| "Failed to dynamically map MMIO BAR into HHDM")?;
        }
        pa += 4096;
    }
    Ok(hhdm.saturating_add(phys))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_4level_page_indices_strictly_bounded() {
        let virt: u64 = kani::any();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        assert!(pml4_idx < 512);
        assert!(pdpt_idx < 512);
        assert!(pd_idx < 512);
        assert!(pt_idx < 512);
    }

    #[kani::proof]
    fn proof_ring3_canonical_never_touches_kernel_pml4_entries() {
        let user_virt: u64 = kani::any();
        kani::assume(user_virt < 0x0000_8000_0000_0000);
        let pml4_idx = ((user_virt >> 39) & 0x1FF) as usize;
        assert!(pml4_idx < 256);
    }

    #[kani::proof]
    fn proof_pte_phys_addr_mask_preserves_4k_frame() {
        let phys: u64 = kani::any();
        kani::assume((phys & 0xFFF) == 0);
        kani::assume(phys <= 0x000F_FFFF_FFFF_F000);
        let flags: u64 = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER;
        let entry = (phys & ADDR_MASK) | flags;
        assert_eq!(entry & ADDR_MASK, phys);
        assert!((entry & FLAG_PRESENT) != 0);
    }

    #[kani::proof]
    fn proof_2m_huge_page_mask_preserves_alignment() {
        let phys: u64 = kani::any();
        kani::assume((phys & HUGE_2M_OFFSET_MASK) == 0);
        kani::assume(phys <= HUGE_2M_MASK);
        let entry = (phys & HUGE_2M_MASK) | FLAG_PRESENT | FLAG_WRITABLE | FLAG_HUGE_2M;
        assert_eq!(entry & HUGE_2M_MASK, phys);
        assert!((entry & FLAG_HUGE_2M) != 0);
    }

    #[kani::proof]
    fn proof_1g_huge_page_mask_preserves_alignment() {
        let phys: u64 = kani::any();
        kani::assume((phys & HUGE_1G_OFFSET_MASK) == 0);
        kani::assume(phys <= HUGE_1G_MASK);
        let entry = (phys & HUGE_1G_MASK) | FLAG_PRESENT | FLAG_WRITABLE | FLAG_HUGE_1G;
        assert_eq!(entry & HUGE_1G_MASK, phys);
        assert!((entry & FLAG_HUGE_1G) != 0);
    }
}
