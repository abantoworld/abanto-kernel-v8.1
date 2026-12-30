//! ABANTO Universal Middle Layer ABI (`abanto-bridge` vDSO & `Abanto-UIR` 64-bit IR Contract)
//!
//! Strictly `#![no_std]` and zero-heap (`core` only).
//! Defines:
//! - [`AbantoBridgeApi`]: Portable vDSO function table sitting between `abanto-kernel.akb`
//!   (Ring-0 / EL1) and universal `.aos`, `.aui`, `.adm`, and `.aep` modules (Ring-3 / EL0).
//! - [`UirHeader`] & [`UirInsn`]: Compact, deterministic 64-bit register intermediate
//!   representation (`Abanto-UIR`, magic `b"AUIR"`, `target_arch = 0xFFFF`) compiled AOT
//!   by `abanto-bridge` into native `x86_64` or `aarch64` machine code inside W^X memory.

use core::mem::size_of;
use core::sync::atomic::{AtomicPtr, Ordering};

/// Magic identifier: `"ABRG80\0\0"` in little-endian `u64`.
pub const ABANTO_BRIDGE_MAGIC: u64 = 0x0000_3038_4752_4241;
pub const ABANTO_BRIDGE_VERSION: u32 = 1;

/// Canonical lower-half Ring-3 / EL0 virtual address where `abanto-kernel` maps the
/// host-native `abanto-bridge` runtime loader stub for universal (`0xFFFF`) modules.
pub const ABANTO_BRIDGE_BASE_VA: u64 = 0x0000_0000_0700_0000;

/// Maximum virtual size mapped for the host-native `abanto-bridge` runtime stub (256 KiB).
pub const ABANTO_BRIDGE_MAX_BYTES: usize = 256 * 1024;

/// Four-byte magic marking an `Abanto-UIR` universal bytecode payload (`b"AUIR"`).
pub const MAGIC_AUIR: [u8; 4] = *b"AUIR";
pub const ABANTO_UIR_VERSION: u16 = 1;

/// Number of 64-bit virtual registers (`r0..=r15`) in the `Abanto-UIR` register machine.
pub const UIR_MAX_REGS: usize = 16;

/// Hard upper bound on `Abanto-UIR` instructions verified in a single linear `O(N)` pass.
pub const UIR_MAX_INSNS: usize = 65_536;

/// Maximum permitted immediate linear memory window size for a universal module (64 MiB).
pub const UIR_MAX_MEM_BYTES: u64 = 64 * 1024 * 1024;

/// Capability flags declared in [`UirHeader::cap_flags`] and enforced statically by the verifier.
pub const UIR_CAP_SYSCALL: u32 = 1 << 0;
pub const UIR_CAP_MMIO: u32 = 1 << 1;
pub const UIR_CAP_DMA: u32 = 1 << 2;
pub const UIR_CAP_IRQ: u32 = 1 << 3;
pub const UIR_CAP_GRANT: u32 = 1 << 4;
pub const UIR_CAP_IO_PROXY: u32 = 1 << 5;

/// ABI API call IDs accepted by `UirOp::CallApi` (dispatched through [`AbantoBridgeApi`]).
pub const BRIDGE_API_SYSCALL_INVOKE: u16 = 1;
pub const BRIDGE_API_MMIO_READ32: u16 = 2;
pub const BRIDGE_API_MMIO_WRITE32: u16 = 3;
pub const BRIDGE_API_MMIO_READ64: u16 = 4;
pub const BRIDGE_API_MMIO_WRITE64: u16 = 5;
pub const BRIDGE_API_DMA_ALLOC: u16 = 6;
pub const BRIDGE_API_DMA_MAP: u16 = 7;
pub const BRIDGE_API_IRQ_SUBSCRIBE: u16 = 8;
pub const BRIDGE_API_GRANT_SHARE: u16 = 9;
pub const BRIDGE_API_TIMER_TICKS: u16 = 10;
pub const BRIDGE_API_SPIN_PAUSE: u16 = 11;
pub const BRIDGE_API_PORT_READ: u16 = 12;
pub const BRIDGE_API_PORT_WRITE: u16 = 13;
pub const BRIDGE_API_PCI_ECAM_READ32: u16 = 14;

/// Portable vDSO function table exposed by `abanto-bridge` to OS, GUI, drivers, and apps.
///
/// Modules call through these architecture-independent entries instead of emitting raw
/// `x86_64` port I/O (`in`/`out`), `CR3`, `RDTSC`, `CPUID`, or `ARM64` system register ops.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AbantoBridgeApi {
    pub magic: u64,
    pub version: u32,
    pub host_arch: u16,
    pub reserved: u16,

    /// Generic syscall proxy (`num`, `arg0`, `arg1`, `arg2`, `arg3`) -> `i64`.
    pub syscall_invoke: extern "C" fn(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64,

    /// Capability-checked MMIO reads/writes.
    pub mmio_read8: extern "C" fn(base: u64, offset: u64) -> u8,
    pub mmio_read16: extern "C" fn(base: u64, offset: u64) -> u16,
    pub mmio_read32: extern "C" fn(base: u64, offset: u64) -> u32,
    pub mmio_read64: extern "C" fn(base: u64, offset: u64) -> u64,
    pub mmio_write8: extern "C" fn(base: u64, offset: u64, value: u8),
    pub mmio_write16: extern "C" fn(base: u64, offset: u64, value: u16),
    pub mmio_write32: extern "C" fn(base: u64, offset: u64, value: u32),
    pub mmio_write64: extern "C" fn(base: u64, offset: u64, value: u64),

    /// Legacy/proxied I/O bus access (width: 1, 2, or 4 bytes). On non-x86 hosts these map
    /// cleanly to registered MMIO windows or return safe defaults without faulting.
    pub io_port_read: extern "C" fn(port: u16, width: u8) -> u32,
    pub io_port_write: extern "C" fn(port: u16, width: u8, value: u32),

    /// DMA buffer allocation & mapping proxies.
    pub dma_alloc: extern "C" fn(byte_len: u64, align: u64, out_phys: *mut u64) -> u64,
    pub dma_map: extern "C" fn(phys_addr: u64, byte_len: u64, flags: u64) -> u64,
    pub dma_unmap: extern "C" fn(virt_addr: u64, byte_len: u64) -> i64,

    /// IRQ subscription / acknowledgement proxies.
    pub irq_subscribe: extern "C" fn(irq_line: u32, event_cap: u64) -> i64,
    pub irq_ack: extern "C" fn(irq_line: u32) -> i64,

    /// Zero-copy shared memory grant helper (`peer_domain`, `va`, `byte_len`, `perms`).
    pub grant_share: extern "C" fn(peer_domain: u64, va: u64, byte_len: u64, perms: u32) -> i64,

    /// Portable monotonic timestamp / cycle counter & cooperative spin-wait/halt hints.
    pub timer_ticks: extern "C" fn() -> u64,
    pub spin_pause: extern "C" fn(),
    pub cpu_halt: extern "C" fn(),

    /// Portable PCIe config-space 32-bit read via mapped ECAM VA (with host fallback).
    pub pci_ecam_read32: extern "C" fn(ecam_va: u64, bus: u8, dev: u8, func: u8, offset: u16) -> u32,
}

/// Optional process-local active bridge vDSO pointer registered by `abanto-bridge` or loader.
static ACTIVE_BRIDGE_API: AtomicPtr<AbantoBridgeApi> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the active [`AbantoBridgeApi`] vDSO table for the current Ring-3 / EL0 domain.
///
/// # Safety
/// `api` must either be null or point to a `'static` / domain-lifetime valid [`AbantoBridgeApi`]
/// whose magic equals [`ABANTO_BRIDGE_MAGIC`] and version equals [`ABANTO_BRIDGE_VERSION`].
#[inline]
pub unsafe fn register_bridge_api(api: *const AbantoBridgeApi) -> bool {
    if !api.is_null() {
        let tbl = unsafe { &*api };
        if tbl.magic != ABANTO_BRIDGE_MAGIC || tbl.version != ABANTO_BRIDGE_VERSION {
            return false;
        }
    }
    ACTIVE_BRIDGE_API.store(api as *mut AbantoBridgeApi, Ordering::Release);
    true
}

/// Returns the active [`AbantoBridgeApi`] table if one has been registered in this domain.
#[inline]
pub fn bridge_api() -> Option<&'static AbantoBridgeApi> {
    let ptr = ACTIVE_BRIDGE_API.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &*ptr })
    }
}

/// Portable I/O bus read routed strictly through [`AbantoBridgeApi`].
#[inline]
pub fn bridge_io_read8(port: u16) -> u8 {
    match bridge_api() {
        Some(api) => (api.io_port_read)(port, 1) as u8,
        None => 0,
    }
}

#[inline]
pub fn bridge_io_read16(port: u16) -> u16 {
    match bridge_api() {
        Some(api) => (api.io_port_read)(port, 2) as u16,
        None => 0,
    }
}

#[inline]
pub fn bridge_io_read32(port: u16) -> u32 {
    match bridge_api() {
        Some(api) => (api.io_port_read)(port, 4),
        None => 0xFFFF_FFFF,
    }
}

/// Portable I/O bus write routed strictly through [`AbantoBridgeApi`].
#[inline]
pub fn bridge_io_write8(port: u16, value: u8) {
    if let Some(api) = bridge_api() {
        (api.io_port_write)(port, 1, value as u32);
    }
}

#[inline]
pub fn bridge_io_write16(port: u16, value: u16) {
    if let Some(api) = bridge_api() {
        (api.io_port_write)(port, 2, value as u32);
    }
}

#[inline]
pub fn bridge_io_write32(port: u16, value: u32) {
    if let Some(api) = bridge_api() {
        (api.io_port_write)(port, 4, value);
    }
}

/// Portable MMIO helpers routed through [`AbantoBridgeApi`] with volatile fallback.
#[inline]
pub fn bridge_mmio_read32(base: u64, offset: u64) -> u32 {
    if let Some(api) = bridge_api() {
        return (api.mmio_read32)(base, offset);
    }
    if base < 0x1000 {
        return 0;
    }
    unsafe { core::ptr::read_volatile((base.wrapping_add(offset)) as *const u32) }
}

#[inline]
pub fn bridge_mmio_write32(base: u64, offset: u64, value: u32) {
    if let Some(api) = bridge_api() {
        (api.mmio_write32)(base, offset, value);
        return;
    }
    if base < 0x1000 {
        return;
    }
    unsafe { core::ptr::write_volatile((base.wrapping_add(offset)) as *mut u32, value) };
}

/// Portable spin-loop hint routed through [`AbantoBridgeApi`], falling back to `core::hint::spin_loop`.
#[inline]
pub fn bridge_pause() {
    if let Some(api) = bridge_api() {
        (api.spin_pause)();
    } else {
        core::hint::spin_loop();
    }
}

/// Portable monotonic timer/tick read routed through [`AbantoBridgeApi`].
#[inline]
pub fn bridge_timer_ticks() -> u64 {
    match bridge_api() {
        Some(api) => (api.timer_ticks)(),
        None => 0,
    }
}

/// Portable idle/halt hint used in panics or wait loops without raw arch `asm!`.
#[inline]
pub fn bridge_halt() {
    if let Some(api) = bridge_api() {
        (api.cpu_halt)();
    } else {
        core::hint::spin_loop();
    }
}

/// Portable PCIe configuration space 32-bit read routed through [`AbantoBridgeApi`].
#[inline]
pub fn bridge_pci_ecam_read32(ecam_va: u64, bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
    if let Some(api) = bridge_api() {
        return (api.pci_ecam_read32)(ecam_va, bus, dev, func, offset);
    }
    if ecam_va >= 0x1000 {
        let off = (offset & 0xFFC) as u64;
        return unsafe { core::ptr::read_volatile((ecam_va.wrapping_add(off)) as *const u32) };
    }
    0xFFFF_FFFF
}

/// 64-byte header preceding an `Abanto-UIR` 64-bit register bytecode stream (`b"AUIR"`).
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UirHeader {
    pub magic: [u8; 4],      // b"AUIR"
    pub version: u16,        // ABANTO_UIR_VERSION (1)
    pub module_kind: u16,    // 1=ADM, 2=AEP, 3=AOS, 4=AUI
    pub cap_flags: u32,      // UIR_CAP_* bitmask
    pub insn_count: u32,     // Number of 16-byte UirInsn records following header
    pub entry_insn: u32,     // Entry instruction index (0..insn_count)
    pub data_size: u32,      // Initialized static data bytes following instructions
    pub mem_bytes: u64,      // Required sandboxed linear memory bytes (<= UIR_MAX_MEM_BYTES)
    pub checksum: u64,       // FNV-1a 64-bit checksum over insn stream + static data
    pub reserved: [u8; 24],
}

const _: () = assert!(size_of::<UirHeader>() == 64);

impl UirHeader {
    pub const SIZE: usize = size_of::<Self>();

    /// Returns `true` if `bytes` begins with the `b"AUIR"` universal IR magic.
    #[inline]
    pub fn is_uir(bytes: &[u8]) -> bool {
        bytes.len() >= 4 && bytes[0..4] == MAGIC_AUIR
    }
}

/// Compact 64-bit register opcodes for `Abanto-UIR`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UirOp {
    Nop = 0x00,
    MovImm = 0x01,   // r[dst] = imm
    Mov = 0x02,      // r[dst] = r[src1]
    Add = 0x03,      // r[dst] = r[src1].wrapping_add(r[src2])
    Sub = 0x04,      // r[dst] = r[src1].wrapping_sub(r[src2])
    Mul = 0x05,      // r[dst] = r[src1].wrapping_mul(r[src2])
    And = 0x06,      // r[dst] = r[src1] & r[src2]
    Or = 0x07,       // r[dst] = r[src1] | r[src2]
    Xor = 0x08,      // r[dst] = r[src1] ^ r[src2]
    Shl = 0x09,      // r[dst] = r[src1] << (r[src2] & 63)
    Shr = 0x0A,      // r[dst] = r[src1] >> (r[src2] & 63)
    Cmp = 0x0B,      // cmp_flag = (r[src1] == r[src2]) ? 0 : (r[src1] < r[src2] ? -1 : 1)
    Load64 = 0x10,   // r[dst] = mem[r[src1] + imm] (bounds-checked)
    Store64 = 0x11,  // mem[r[dst] + imm] = r[src1] (bounds-checked)
    Load32 = 0x12,   // r[dst] = mem32[r[src1] + imm] (bounds-checked)
    Store32 = 0x13,  // mem32[r[dst] + imm] = r[src1] (bounds-checked)
    Load8 = 0x14,    // r[dst] = mem8[r[src1] + imm] (bounds-checked)
    Store8 = 0x15,   // mem8[r[dst] + imm] = r[src1] (bounds-checked)
    Jmp = 0x20,      // pc = imm (must be in 0..insn_count)
    Jz = 0x21,       // if r[src1] == 0 { pc = imm }
    Jnz = 0x22,      // if r[src1] != 0 { pc = imm }
    CallApi = 0x30,  // r[dst] = bridge_api[flags](r[src1], r[src2])
    Syscall = 0x31,  // r[dst] = sys(num=imm, r[src1], r[src2])
    Ret = 0x3F,      // return r[src1]
}

impl UirOp {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x00 => Some(Self::Nop),
            0x01 => Some(Self::MovImm),
            0x02 => Some(Self::Mov),
            0x03 => Some(Self::Add),
            0x04 => Some(Self::Sub),
            0x05 => Some(Self::Mul),
            0x06 => Some(Self::And),
            0x07 => Some(Self::Or),
            0x08 => Some(Self::Xor),
            0x09 => Some(Self::Shl),
            0x0A => Some(Self::Shr),
            0x0B => Some(Self::Cmp),
            0x10 => Some(Self::Load64),
            0x11 => Some(Self::Store64),
            0x12 => Some(Self::Load32),
            0x13 => Some(Self::Store32),
            0x14 => Some(Self::Load8),
            0x15 => Some(Self::Store8),
            0x20 => Some(Self::Jmp),
            0x21 => Some(Self::Jz),
            0x22 => Some(Self::Jnz),
            0x30 => Some(Self::CallApi),
            0x31 => Some(Self::Syscall),
            0x3F => Some(Self::Ret),
            _ => None,
        }
    }
}

/// Fixed 16-byte `Abanto-UIR` instruction record (little-endian).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UirInsn {
    pub op: u8,
    pub dst: u8,
    pub src1: u8,
    pub src2: u8,
    pub flags: u16,
    pub _pad: u16,
    pub imm: u64,
}

const _: () = assert!(size_of::<UirInsn>() == 16);

impl UirInsn {
    pub const SIZE: usize = size_of::<Self>();

    #[inline]
    pub const fn new(op: UirOp, dst: u8, src1: u8, src2: u8, flags: u16, imm: u64) -> Self {
        Self {
            op: op as u8,
            dst,
            src1,
            src2,
            flags,
            _pad: 0,
            imm,
        }
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.op;
        b[1] = self.dst;
        b[2] = self.src1;
        b[3] = self.src2;
        b[4..6].copy_from_slice(&self.flags.to_le_bytes());
        b[6..8].copy_from_slice(&self._pad.to_le_bytes());
        b[8..16].copy_from_slice(&self.imm.to_le_bytes());
        b
    }

    #[inline]
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        Some(Self {
            op: b[0],
            dst: b[1],
            src1: b[2],
            src2: b[3],
            flags: u16::from_le_bytes([b[4], b[5]]),
            _pad: u16::from_le_bytes([b[6], b[7]]),
            imm: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        })
    }
}
