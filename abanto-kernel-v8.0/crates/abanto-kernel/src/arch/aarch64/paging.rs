//! AArch64 4-Level Translation Tables (`TTBR0_EL1` / `TTBR1_EL1` / `MAIR_EL1` / `TCR_EL1`)

use crate::hal::PageFlags;

/// Standard `MAIR_EL1` attribute indices:
/// - Attr0: Normal Write-Back Inner/Outer Cacheable (`0xFF`)
/// - Attr1: Device-nGnRE (`0x04`)
/// - Attr2: Normal Non-Cacheable / Write-Combining (`0x44`)
pub const MAIR_VALUE: u64 = (0xFF << 0) | (0x04 << 8) | (0x44 << 16);

pub const DESC_VALID: u64 = 1 << 0;
pub const DESC_PAGE: u64 = 1 << 1;
/// Level-0/1/2 table descriptor (`[1:0] = 0b11`) pointing to a next-level translation table.
pub const DESC_TABLE: u64 = DESC_VALID | DESC_PAGE;
pub const DESC_ATTR_NORMAL: u64 = 0 << 2;
pub const DESC_ATTR_DEVICE: u64 = 1 << 2;
pub const DESC_ATTR_NC: u64 = 2 << 2;
pub const DESC_AP_RW_EL1: u64 = 0b00 << 6;
pub const DESC_AP_RW_ALL: u64 = 0b01 << 6;
pub const DESC_AP_RO_EL1: u64 = 0b10 << 6;
pub const DESC_AP_RO_ALL: u64 = 0b11 << 6;
pub const DESC_SH_INNER: u64 = 0b11 << 8;
pub const DESC_AF: u64 = 1 << 10;
pub const DESC_PXN: u64 = 1 << 53;
pub const DESC_UXN: u64 = 1 << 54;
/// Software-defined bit [55] in ARMv8-A PTE/block descriptors marking borrowed grants/MMIO.
pub const DESC_SW_BORROWED: u64 = 1 << 55;
pub const TTBR_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Translates architecture-independent [`PageFlags`] into an AArch64 4 KiB page or 2M/1G block descriptor.
pub fn translate_page_flags(flags: PageFlags) -> u64 {
    if !flags.contains(PageFlags::PRESENT) {
        return 0;
    }
    let mut desc = DESC_VALID | DESC_AF | DESC_SH_INNER;
    if !flags.contains(PageFlags::HUGE_2M) && !flags.contains(PageFlags::HUGE_1G) {
        desc |= DESC_PAGE;
    }
    if flags.contains(PageFlags::DEVICE) {
        desc |= DESC_ATTR_DEVICE;
    } else if flags.contains(PageFlags::WRITE_COMBINING) || flags.contains(PageFlags::WRITE_THROUGH) {
        desc |= DESC_ATTR_NC;
    } else {
        desc |= DESC_ATTR_NORMAL;
    }
    let user = flags.contains(PageFlags::USER);
    let writable = flags.contains(PageFlags::WRITE);
    desc |= match (user, writable) {
        (true, true) => DESC_AP_RW_ALL,
        (true, false) => DESC_AP_RO_ALL,
        (false, true) => DESC_AP_RW_EL1,
        (false, false) => DESC_AP_RO_EL1,
    };
    if !flags.contains(PageFlags::EXEC) {
        desc |= DESC_PXN | DESC_UXN;
    } else if user {
        // Never allow EL1 execution of user-mapped pages (PAN/PXN hardening).
        desc |= DESC_PXN;
    } else {
        desc |= DESC_UXN;
    }
    if flags.contains(PageFlags::BORROWED) {
        desc |= DESC_SW_BORROWED;
    }
    desc
}

#[inline(always)]
pub fn read_ttbr0() -> u64 {
    let mut val: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, ttbr0_el1", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val & TTBR_ADDR_MASK
}

#[inline(always)]
pub fn read_ttbr1() -> u64 {
    let mut val: u64 = 0;
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("mrs {}, ttbr1_el1", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val & TTBR_ADDR_MASK
}

/// # Safety
/// `root_phys` must be a 4 KiB-aligned valid level-0 translation table physical address.
#[inline(always)]
pub unsafe fn write_ttbr0(root_phys: u64) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {0}",
            "isb",
            in(reg) (root_phys & TTBR_ADDR_MASK),
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = root_phys;
}

#[inline(always)]
pub fn switch_root_table(root_phys: u64, asid: u16, _no_flush: bool) {
    let encoded = ((asid as u64) << 48) | (root_phys & TTBR_ADDR_MASK);
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {0}",
            "isb",
            in(reg) encoded,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = encoded;
}

/// Programs `MAIR_EL1` with cacheable, device, and write-combining attribute slots.
pub fn init_mair_el1() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "msr mair_el1, {0}",
            "isb",
            in(reg) MAIR_VALUE,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline(always)]
pub fn flush_page(vaddr: u64) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaae1is, {0}",
            "dsb ish",
            "isb",
            in(reg) (vaddr >> 12),
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = vaddr;
}

#[inline(always)]
pub fn flush_asid(asid: u16) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        let encoded = (asid as u64) << 48;
        core::arch::asm!(
            "dsb ishst",
            "tlbi aside1is, {0}",
            "dsb ish",
            "isb",
            in(reg) encoded,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    let _ = asid;
}

#[inline(always)]
pub fn flush_all() {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
    }
}
