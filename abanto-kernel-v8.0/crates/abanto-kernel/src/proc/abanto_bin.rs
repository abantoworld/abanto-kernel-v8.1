//! ABANTO Custom Binary Loader (`AOS8`, `AUI8` — Zero-ELF Isolated Ring-3 Loader)
//!
//! Replaces ELF64 parsing with strict verification of the 32-byte `AbantoModuleHeader`:
//! - Magic bytes (`AOS8` = `[0x41, 0x4F, 0x53, 0x38]`, `AUI8` = `[0x41, 0x55, 0x49, 0x38]`)
//! - Version (`0x0800`) and `module_type` consistency
//! - Full 64-bit FNV-1a payload integrity checksum verification before memory mapping

use crate::mm::frame::{alloc_frame, align_up_4k, hhdm_offset};
use crate::mm::paging::{AddressSpace, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE};
use abanto_abi::bridge::{UirHeader, ABANTO_BRIDGE_BASE_VA, ABANTO_BRIDGE_MAX_BYTES};
use abanto_abi::handoff::ProcessRole;
use abanto_abi::module_format::{
    AbantoFatModuleHeader, AbantoModuleHeader, MODULE_TYPE_GUI, MODULE_TYPE_OS,
};
use abanto_abi::module_lifecycle::{AbantoWxTrailer, ABANTO_ARCH_UNIVERSAL};
use abanto_abi::PAGE_SIZE_4K;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

static BRIDGE_STUB_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static BRIDGE_STUB_LEN: AtomicUsize = AtomicUsize::new(0);

/// Registers the host-native `abanto-bridge` runtime loader binary supplied by boot/ESP.
/// The kernel never translates bytecode; it only maps this native stub into Ring-3 / EL0
/// when launching universal (`target_arch == 0xFFFF`, `b"AUIR"`) modules.
///
/// # Safety
/// `ptr` must remain valid for the kernel lifetime and point to at least `len` bytes.
pub unsafe fn register_bridge_stub_image(ptr: *const u8, len: usize) {
    if ptr.is_null() || len == 0 || len > ABANTO_BRIDGE_MAX_BYTES {
        BRIDGE_STUB_PTR.store(core::ptr::null_mut(), Ordering::Release);
        BRIDGE_STUB_LEN.store(0, Ordering::Release);
        return;
    }
    BRIDGE_STUB_PTR.store(ptr as *mut u8, Ordering::Release);
    BRIDGE_STUB_LEN.store(len, Ordering::Release);
}

/// Returns `true` if a module carries a universal (`target_arch == 0xFFFF`) `ABWX` trailer
/// or begins with the `Abanto-UIR` magic (`b"AUIR"`). Zero translation logic lives in kernel.
#[inline]
pub fn is_universal_payload(raw_slice: &[u8], payload: &[u8], hdr_size: usize) -> bool {
    if let Some(wx) = AbantoWxTrailer::parse_after_payload(raw_slice, hdr_size.saturating_add(payload.len())) {
        if wx.target_arch == ABANTO_ARCH_UNIVERSAL {
            return true;
        }
    }
    UirHeader::is_uir(payload)
}

/// Maps the host-native `abanto-bridge` Ring-3 / EL0 entry stub strictly `R+X` (never `W+X`)
/// at [`ABANTO_BRIDGE_BASE_VA`] inside `space` and returns its entry virtual address.
pub fn map_bridge_entry_stub(space: &AddressSpace) -> Result<u64, &'static str> {
    let ptr = BRIDGE_STUB_PTR.load(Ordering::Acquire);
    let len = BRIDGE_STUB_LEN.load(Ordering::Acquire);
    if ptr.is_null() || len == 0 {
        return Err("Host-native abanto-bridge stub image not registered");
    }
    let hhdm = hhdm_offset();
    let stub_bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
    let mapped_end = align_up_4k(
        ABANTO_BRIDGE_BASE_VA
            .checked_add(len as u64)
            .ok_or("Bridge stub end overflow")?,
    );
    let mut page_va = ABANTO_BRIDGE_BASE_VA;
    let mut copied = 0usize;
    while page_va < mapped_end {
        let frame_phys = alloc_frame().ok_or("OOM mapping abanto-bridge stub page")?;
        space
            .map_4k(page_va, frame_phys, FLAG_PRESENT | FLAG_USER)
            .map_err(|_| "map_4k failed on abanto-bridge stub")?;
        let chunk = len.saturating_sub(copied).min(PAGE_SIZE_4K);
        if chunk > 0 {
            unsafe {
                let dst = (hhdm + frame_phys) as *mut u8;
                core::ptr::copy_nonoverlapping(stub_bytes.as_ptr().add(copied), dst, chunk);
            }
            copied += chunk;
        }
        page_va += PAGE_SIZE_4K as u64;
    }
    Ok(ABANTO_BRIDGE_BASE_VA)
}

pub struct LoadedAbantoBinary {
    pub role: ProcessRole,
    pub address_space: AddressSpace,
    pub entry_rip: u64,
    pub stack_top: u64,
    pub payload_bytes: u64,
    pub checksum: u64,
    pub is_universal: bool,
}

/// Validates a custom 32-byte `AbantoModuleHeader` binary (`AOS8` or `AUI8`),
/// verifies its 64-bit FNV-1a checksum over the entire payload, allocates an
/// isolated Ring-3 / EL0 address space, maps code+data at canonical virtual base
/// (or RO+NX + `abanto-bridge` stub when `target_arch == 0xFFFF`),
/// and provisions a 32 KiB NX user stack.
pub fn load_abanto_module_isolated(
    raw_bytes: &[u8],
    stack_base_vaddr: u64,
) -> Result<LoadedAbantoBinary, &'static str> {
    let raw_bytes = AbantoFatModuleHeader::resolve_slice(raw_bytes)?;
    let (hdr, payload) = AbantoModuleHeader::parse(raw_bytes)?;
    let is_universal = is_universal_payload(raw_bytes, payload, AbantoModuleHeader::SIZE);

    let role = match hdr.module_type {
        MODULE_TYPE_OS => ProcessRole::AbantoOs,
        MODULE_TYPE_GUI => ProcessRole::AsutraGui,
        _ => return Err("Unsupported module_type for Ring-3 domain (expected AOS8/AUI8)"),
    };

    let base_va = hdr
        .canonical_base_va()
        .ok_or("Missing canonical base virtual address")?;
    let mut entry_rip = base_va
        .checked_add(hdr.entry_offset)
        .ok_or("Entry RIP overflow")?;

    if entry_rip >= 0x0000_8000_0000_0000 {
        return Err("Module entry outside Ring-3 canonical lower half");
    }

    let mapped_end = align_up_4k(
        base_va
            .checked_add(payload.len() as u64)
            .ok_or("Module end overflow")?,
    );
    if mapped_end >= 0x0000_8000_0000_0000 {
        return Err("Module payload overlaps kernel half");
    }

    let space = AddressSpace::new_user_isolated().ok_or("OOM creating user PML4")?;
    let hhdm = hhdm_offset();

    // Universal modules are data-only inside the kernel: map RO+NX and jump to abanto-bridge.
    let page_flags = if is_universal {
        FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE
    } else {
        FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE
    };
    let mut page_va = base_va;
    let mut copied = 0usize;

    while page_va < mapped_end {
        let frame_phys = alloc_frame().ok_or("OOM mapping ABANTO module page")?;
        space
            .map_4k(page_va, frame_phys, page_flags)
            .map_err(|_| "map_4k failed")?;

        let remain = payload.len().saturating_sub(copied);
        let chunk = remain.min(PAGE_SIZE_4K);
        if chunk > 0 {
            unsafe {
                let dst = (hhdm + frame_phys) as *mut u8;
                core::ptr::copy_nonoverlapping(payload.as_ptr().add(copied), dst, chunk);
            }
            copied += chunk;
        }
        page_va += PAGE_SIZE_4K as u64;
    }

    if is_universal {
        entry_rip = map_bridge_entry_stub(&space)?;
    }

    // Map 8 pages (32 KiB) of Ring-3 stack with strict NX + RW + USER
    const STACK_PAGES: u64 = 8;
    let stack_flags = FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE;
    for p in 0..STACK_PAGES {
        let va = stack_base_vaddr + p * (PAGE_SIZE_4K as u64);
        let frame = alloc_frame().ok_or("OOM user stack")?;
        space
            .map_4k(va, frame, stack_flags)
            .map_err(|_| "stack map failed")?;
    }

    let stack_top = stack_base_vaddr + STACK_PAGES * (PAGE_SIZE_4K as u64) - 16;

    Ok(LoadedAbantoBinary {
        role,
        address_space: space,
        entry_rip,
        stack_top,
        payload_bytes: hdr.payload_size,
        checksum: hdr.checksum,
        is_universal,
    })
}
