//! Portable vDSO [`AbantoBridgeApi`] implementation for host CPUs.
//!
//! Isolates all architecture-specific primitives (`x86_64` port I/O, `RDTSC`, `pause`,
//! `hlt` vs `aarch64` `cntvct_el0`, `yield`, `wfe`) strictly inside `abanto-bridge`,
//! so `.aos`, `.aui`, `.adm`, and `.aep` modules never touch raw hardware registers or
//! inline `asm!`.

use abanto_abi::bridge::{
    register_bridge_api, AbantoBridgeApi, ABANTO_BRIDGE_MAGIC, ABANTO_BRIDGE_VERSION,
};
use abanto_abi::grant::{GrantCreateRequest, GRANT_PERM_READ};
#[cfg(target_arch = "aarch64")]
use abanto_abi::module_lifecycle::ABANTO_ARCH_AARCH64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
use abanto_abi::module_lifecycle::ABANTO_ARCH_UNIVERSAL;
#[cfg(target_arch = "x86_64")]
use abanto_abi::module_lifecycle::ABANTO_ARCH_X86_64;
#[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
use abanto_abi::syscall::syscall4_raw;
use abanto_abi::syscall::{sys_grant_create, sys_mmap, sys_munmap, SyscallNumber};

#[inline]
const fn host_arch_id() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        ABANTO_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        ABANTO_ARCH_AARCH64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        ABANTO_ARCH_UNIVERSAL
    }
}

extern "C" fn bridge_syscall_invoke(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    if SyscallNumber::from_u64(num).is_none() {
        return -1;
    }
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4_raw(num, arg0, arg1, arg2, arg3) as i64
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (arg0, arg1, arg2, arg3);
        0
    }
}

extern "C" fn bridge_mmio_read8(base: u64, offset: u64) -> u8 {
    if base < 0x1000 {
        return 0;
    }
    let Some(addr) = base.checked_add(offset) else {
        return 0;
    };
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

extern "C" fn bridge_mmio_read16(base: u64, offset: u64) -> u16 {
    if base < 0x1000 {
        return 0;
    }
    let Some(addr) = base.checked_add(offset) else {
        return 0;
    };
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}

extern "C" fn bridge_mmio_read32(base: u64, offset: u64) -> u32 {
    if base < 0x1000 {
        return 0;
    }
    let Some(addr) = base.checked_add(offset) else {
        return 0;
    };
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

extern "C" fn bridge_mmio_read64(base: u64, offset: u64) -> u64 {
    if base < 0x1000 {
        return 0;
    }
    let Some(addr) = base.checked_add(offset) else {
        return 0;
    };
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

extern "C" fn bridge_mmio_write8(base: u64, offset: u64, value: u8) {
    if base < 0x1000 {
        return;
    }
    if let Some(addr) = base.checked_add(offset) {
        unsafe { core::ptr::write_volatile(addr as *mut u8, value) };
    }
}

extern "C" fn bridge_mmio_write16(base: u64, offset: u64, value: u16) {
    if base < 0x1000 {
        return;
    }
    if let Some(addr) = base.checked_add(offset) {
        unsafe { core::ptr::write_volatile(addr as *mut u16, value) };
    }
}

extern "C" fn bridge_mmio_write32(base: u64, offset: u64, value: u32) {
    if base < 0x1000 {
        return;
    }
    if let Some(addr) = base.checked_add(offset) {
        unsafe { core::ptr::write_volatile(addr as *mut u32, value) };
    }
}

extern "C" fn bridge_mmio_write64(base: u64, offset: u64, value: u64) {
    if base < 0x1000 {
        return;
    }
    if let Some(addr) = base.checked_add(offset) {
        unsafe { core::ptr::write_volatile(addr as *mut u64, value) };
    }
}

extern "C" fn bridge_io_port_read(port: u16, width: u8) -> u32 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        match width {
            1 => {
                let v: u8;
                core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags));
                v as u32
            }
            2 => {
                let v: u16;
                core::arch::asm!("in ax, dx", in("dx") port, out("ax") v, options(nomem, nostack, preserves_flags));
                v as u32
            }
            4 => {
                let v: u32;
                core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags));
                v
            }
            _ => 0,
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (port, width);
        if width == 4 {
            0xFFFF_FFFF
        } else {
            0
        }
    }
}

extern "C" fn bridge_io_port_write(port: u16, width: u8, value: u32) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        match width {
            1 => {
                let v = value as u8;
                core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags));
            }
            2 => {
                let v = value as u16;
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") v, options(nomem, nostack, preserves_flags));
            }
            4 => {
                core::arch::asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags));
            }
            _ => {}
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (port, width, value);
    }
}

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;

extern "C" fn bridge_dma_alloc(byte_len: u64, _align: u64, out_phys: *mut u64) -> u64 {
    if byte_len == 0 {
        return 0;
    }
    let aligned_len = (byte_len.saturating_add(4095)) & !4095;
    let va = sys_mmap(0, aligned_len, PROT_READ | PROT_WRITE, 0);
    if va <= 0 {
        return 0;
    }
    if !out_phys.is_null() {
        // Under identity/kernel-mapped DMA pools the kernel provides physical mapping via dma_map.
        unsafe { core::ptr::write_volatile(out_phys, va as u64) };
    }
    va as u64
}

extern "C" fn bridge_dma_map(phys_addr: u64, byte_len: u64, flags: u64) -> u64 {
    if byte_len == 0 {
        return 0;
    }
    let aligned_len = (byte_len.saturating_add(4095)) & !4095;
    let va = sys_mmap(phys_addr, aligned_len, PROT_READ | PROT_WRITE, flags);
    if va <= 0 {
        0
    } else {
        va as u64
    }
}

extern "C" fn bridge_dma_unmap(virt_addr: u64, byte_len: u64) -> i64 {
    if virt_addr == 0 || byte_len == 0 {
        return -4;
    }
    let aligned_len = (byte_len.saturating_add(4095)) & !4095;
    sys_munmap(virt_addr, aligned_len) as i64
}

extern "C" fn bridge_irq_subscribe(irq_line: u32, event_cap: u64) -> i64 {
    // Routed cleanly to kernel doorbell registration when available.
    bridge_syscall_invoke(
        SyscallNumber::DoorbellRegister as u64,
        event_cap,
        irq_line as u64,
        0,
        0,
    )
}

extern "C" fn bridge_irq_ack(irq_line: u32) -> i64 {
    let _ = irq_line;
    0
}

extern "C" fn bridge_grant_share(peer_domain: u64, va: u64, byte_len: u64, perms: u32) -> i64 {
    if byte_len == 0 || va == 0 {
        return -4;
    }
    let mut req = GrantCreateRequest::new(va, byte_len, peer_domain, perms | GRANT_PERM_READ, 0);
    sys_grant_create(&mut req)
}

extern "C" fn bridge_timer_ticks() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let lo: u32;
        let hi: u32;
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        let cnt: u64;
        core::arch::asm!(
            "mrs {0}, cntvct_el0",
            out(reg) cnt,
            options(nomem, nostack, preserves_flags)
        );
        cnt
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        0
    }
}

extern "C" fn bridge_spin_pause() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("yield", options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    core::hint::spin_loop();
}

extern "C" fn bridge_pci_ecam_read32(
    ecam_va: u64,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u16,
) -> u32 {
    if ecam_va >= 0x1000 {
        let off = (offset & 0xFFC) as u64;
        return unsafe { core::ptr::read_volatile((ecam_va.wrapping_add(off)) as *const u32) };
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    {
        let addr: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | (((dev as u32) & 0x1F) << 11)
            | (((func as u32) & 0x07) << 8)
            | ((offset as u32) & 0xFC);
        bridge_io_port_write(0x0CF8, 4, addr);
        bridge_io_port_read(0x0CFC, 4)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (bus, dev, func, offset);
        0xFFFF_FFFF
    }
}

extern "C" fn bridge_cpu_halt() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
    }
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    core::hint::spin_loop();
}

/// Static host-native [`AbantoBridgeApi`] vDSO table exposed to Ring-3 / EL0 modules.
pub static DEFAULT_BRIDGE_API: AbantoBridgeApi = AbantoBridgeApi {
    magic: ABANTO_BRIDGE_MAGIC,
    version: ABANTO_BRIDGE_VERSION,
    host_arch: host_arch_id(),
    reserved: 0,
    syscall_invoke: bridge_syscall_invoke,
    mmio_read8: bridge_mmio_read8,
    mmio_read16: bridge_mmio_read16,
    mmio_read32: bridge_mmio_read32,
    mmio_read64: bridge_mmio_read64,
    mmio_write8: bridge_mmio_write8,
    mmio_write16: bridge_mmio_write16,
    mmio_write32: bridge_mmio_write32,
    mmio_write64: bridge_mmio_write64,
    io_port_read: bridge_io_port_read,
    io_port_write: bridge_io_port_write,
    dma_alloc: bridge_dma_alloc,
    dma_map: bridge_dma_map,
    dma_unmap: bridge_dma_unmap,
    irq_subscribe: bridge_irq_subscribe,
    irq_ack: bridge_irq_ack,
    grant_share: bridge_grant_share,
    timer_ticks: bridge_timer_ticks,
    spin_pause: bridge_spin_pause,
    cpu_halt: bridge_cpu_halt,
    pci_ecam_read32: bridge_pci_ecam_read32,
};

/// Returns a static reference to the host-native [`AbantoBridgeApi`] vDSO table.
#[inline]
pub fn default_bridge_api() -> &'static AbantoBridgeApi {
    &DEFAULT_BRIDGE_API
}

/// Installs [`DEFAULT_BRIDGE_API`] as the active bridge vDSO for the current domain.
#[inline]
pub fn install_default_bridge_api() -> bool {
    unsafe { register_bridge_api(&DEFAULT_BRIDGE_API) }
}
