//! `W^X` (Write-then-Execute) runtime translator and Ring-3 / EL0 `_bridge_entry` trampoline.
//!
//! Zero-heap execution flow for universal (`target_arch == 0xFFFF`, `b"AUIR"`) modules:
//! 1. Parse & FNV-verify `Abanto-UIR` payload ([`parse_uir`]).
//! 2. Statically verify bounds, registers, jump targets, and capabilities in `O(N)` ([`verify_uir`]).
//! 3. Map a `W` (RW, non-exec) staging code buffer via `sys_mmap`.
//! 4. Emit native `x86_64` or `aarch64` instructions into that buffer.
//! 5. Flip code buffer strictly to `R+X` (never simultaneous `W+X`), flush AArch64 I-cache.
//! 6. Execute translated entry point with sandboxed linear memory + [`AbantoBridgeApi`].

use crate::api::{default_bridge_api, install_default_bridge_api};
#[cfg(target_arch = "aarch64")]
use crate::emit_aarch64::emit_aarch64;
#[cfg(target_arch = "x86_64")]
use crate::emit_x86_64::emit_x86_64;
use crate::emit_x86_64::EmitError;
use crate::uir::{parse_uir, UirModule, UirParseError};
use crate::verifier::{verify_uir, VerifyError};
use abanto_abi::bridge::{
    AbantoBridgeApi, BRIDGE_API_DMA_ALLOC, BRIDGE_API_DMA_MAP, BRIDGE_API_GRANT_SHARE,
    BRIDGE_API_IRQ_SUBSCRIBE, BRIDGE_API_MMIO_READ32, BRIDGE_API_MMIO_READ64,
    BRIDGE_API_MMIO_WRITE32, BRIDGE_API_MMIO_WRITE64, BRIDGE_API_PORT_READ, BRIDGE_API_PORT_WRITE,
    BRIDGE_API_SPIN_PAUSE, BRIDGE_API_SYSCALL_INVOKE, BRIDGE_API_TIMER_TICKS,
};
use abanto_abi::syscall::{sys_exit, sys_mmap, sys_munmap};

/// Signature of `CallApi` trampoline invoked by AOT-emitted `Abanto-UIR` code.
pub type UirApiTrampolineFn =
    extern "C" fn(api_id: u64, arg0: u64, arg1: u64, api: *const AbantoBridgeApi) -> u64;

/// Signature of `Syscall` trampoline invoked by AOT-emitted `Abanto-UIR` code.
pub type UirSysTrampolineFn =
    extern "C" fn(num: u64, arg0: u64, arg1: u64, api: *const AbantoBridgeApi) -> u64;

/// Signature of the AOT-emitted native entry function.
pub type UirEntryFn = extern "C" fn(
    ctx: u64,
    mem_base: *mut u8,
    mem_len: u64,
    api: *const AbantoBridgeApi,
    api_trampoline: UirApiTrampolineFn,
    sys_trampoline: UirSysTrampolineFn,
) -> u64;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;

const MAX_STATIC_OFFSET_ENTRIES: usize = 4096;
const CODE_BUF_DEFAULT_BYTES: usize = 64 * 1024;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BridgeExecError {
    Parse(UirParseError),
    Verify(VerifyError),
    Emit(EmitError),
    MapFailed,
    UnsupportedHostArch,
    ModuleTooLarge,
}

/// Host trampoline dispatching `Abanto-UIR` `CallApi` instructions through [`AbantoBridgeApi`].
pub extern "C" fn default_api_trampoline(
    api_id: u64,
    arg0: u64,
    arg1: u64,
    api_ptr: *const AbantoBridgeApi,
) -> u64 {
    if api_ptr.is_null() {
        return 0;
    }
    let api = unsafe { &*api_ptr };
    match api_id as u16 {
        BRIDGE_API_SYSCALL_INVOKE => (api.syscall_invoke)(arg0, arg1, 0, 0, 0) as u64,
        BRIDGE_API_MMIO_READ32 => (api.mmio_read32)(arg0, arg1) as u64,
        BRIDGE_API_MMIO_WRITE32 => {
            (api.mmio_write32)(arg0, 0, arg1 as u32);
            0
        }
        BRIDGE_API_MMIO_READ64 => (api.mmio_read64)(arg0, arg1),
        BRIDGE_API_MMIO_WRITE64 => {
            (api.mmio_write64)(arg0, 0, arg1);
            0
        }
        BRIDGE_API_DMA_ALLOC => (api.dma_alloc)(arg0, arg1, core::ptr::null_mut()),
        BRIDGE_API_DMA_MAP => (api.dma_map)(arg0, arg1, 0),
        BRIDGE_API_IRQ_SUBSCRIBE => (api.irq_subscribe)(arg0 as u32, arg1) as u64,
        BRIDGE_API_GRANT_SHARE => (api.grant_share)(arg0, arg1, 4096, 1) as u64,
        BRIDGE_API_TIMER_TICKS => (api.timer_ticks)(),
        BRIDGE_API_SPIN_PAUSE => {
            (api.spin_pause)();
            0
        }
        BRIDGE_API_PORT_READ => (api.io_port_read)(arg0 as u16, (arg1.max(1).min(4)) as u8) as u64,
        BRIDGE_API_PORT_WRITE => {
            (api.io_port_write)(arg0 as u16, 1, arg1 as u32);
            0
        }
        _ => 0,
    }
}

/// Host trampoline dispatching `Abanto-UIR` `Syscall` instructions through [`AbantoBridgeApi`].
pub extern "C" fn default_sys_trampoline(
    num: u64,
    arg0: u64,
    arg1: u64,
    api_ptr: *const AbantoBridgeApi,
) -> u64 {
    if api_ptr.is_null() {
        return (-1i64) as u64;
    }
    let api = unsafe { &*api_ptr };
    (api.syscall_invoke)(num, arg0, arg1, 0, 0) as u64
}

/// Translates a verified [`UirModule`] into native host machine code in `code_out`.
pub fn translate_uir_to_host(
    module: &UirModule<'_>,
    code_out: &mut [u8],
    insn_offsets: &mut [u32],
) -> Result<usize, BridgeExecError> {
    #[cfg(target_arch = "x86_64")]
    {
        emit_x86_64(module, code_out, insn_offsets).map_err(BridgeExecError::Emit)
    }
    #[cfg(target_arch = "aarch64")]
    {
        emit_aarch64(module, code_out, insn_offsets).map_err(BridgeExecError::Emit)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (module, code_out, insn_offsets);
        Err(BridgeExecError::UnsupportedHostArch)
    }
}

#[inline]
fn flush_icache_range(ptr: *const u8, len: usize) {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    unsafe {
        let start = ptr as usize;
        let end = start.saturating_add(len);
        let mut cur = start & !63usize;
        while cur < end {
            core::arch::asm!("dc cvau, {0}", in(reg) cur, options(nostack));
            cur += 64;
        }
        core::arch::asm!("dsb ish", options(nostack));
        let mut cur_i = start & !63usize;
        while cur_i < end {
            core::arch::asm!("ic ivau, {0}", in(reg) cur_i, options(nostack));
            cur_i += 64;
        }
        core::arch::asm!("dsb ish", "isb", options(nostack));
    }
    #[cfg(not(all(target_arch = "aarch64", not(kani))))]
    {
        let _ = (ptr, len);
    }
}

/// Verifies, AOT-translates into `W^X` kernel-mapped memory, and executes a universal
/// `Abanto-UIR` module completely in Ring-3 / EL0 without heap allocation.
pub fn execute_universal_module(raw_uir: &[u8], ctx_va: u64) -> Result<u64, BridgeExecError> {
    let module = parse_uir(raw_uir).map_err(BridgeExecError::Parse)?;
    let _report = verify_uir(&module).map_err(BridgeExecError::Verify)?;

    if module.insn_count() > MAX_STATIC_OFFSET_ENTRIES {
        return Err(BridgeExecError::ModuleTooLarge);
    }
    let mut offsets = [0u32; MAX_STATIC_OFFSET_ENTRIES];

    // 1. Allocate sandbox linear memory (strictly RW+NX)
    let mem_len = ((module.header.mem_bytes.max(4096)).saturating_add(4095)) & !4095;
    let mem_va = sys_mmap(0, mem_len, PROT_READ | PROT_WRITE, 0);
    if mem_va <= 0 {
        return Err(BridgeExecError::MapFailed);
    }
    let mem_ptr = mem_va as *mut u8;
    if !module.data_bytes.is_empty() {
        unsafe {
            core::ptr::copy_nonoverlapping(
                module.data_bytes.as_ptr(),
                mem_ptr,
                module.data_bytes.len(),
            );
        }
    }

    // 2. Allocate staging RW code buffer (Write phase of W^X)
    let code_bytes = CODE_BUF_DEFAULT_BYTES.max(module.insn_count().saturating_mul(64));
    let code_map_len = ((code_bytes as u64).saturating_add(4095)) & !4095;
    let code_va = sys_mmap(0, code_map_len, PROT_READ | PROT_WRITE, 0);
    if code_va <= 0 {
        let _ = sys_munmap(mem_va as u64, mem_len);
        return Err(BridgeExecError::MapFailed);
    }

    let code_slice =
        unsafe { core::slice::from_raw_parts_mut(code_va as *mut u8, code_map_len as usize) };
    let emitted_len = match translate_uir_to_host(&module, code_slice, &mut offsets) {
        Ok(n) => n,
        Err(err) => {
            let _ = sys_munmap(code_va as u64, code_map_len);
            let _ = sys_munmap(mem_va as u64, mem_len);
            return Err(err);
        }
    };

    // 3. Re-protect buffer as R+X (Execute phase of W^X) and synchronize instruction cache
    let _ = sys_mmap(code_va as u64, code_map_len, PROT_READ | PROT_EXEC, 1);
    flush_icache_range(code_va as *const u8, emitted_len);

    // 4. Execute translated native entry point
    let api = default_bridge_api();
    let entry: UirEntryFn = unsafe { core::mem::transmute(code_va as usize) };
    let ret = entry(
        ctx_va,
        mem_ptr,
        mem_len,
        api,
        default_api_trampoline,
        default_sys_trampoline,
    );

    let _ = sys_munmap(code_va as u64, code_map_len);
    let _ = sys_munmap(mem_va as u64, mem_len);
    Ok(ret)
}

/// Canonical Ring-3 / EL0 entry stub mapped at `ABANTO_BRIDGE_BASE_VA` by `abanto-kernel`
/// whenever a universal (`target_arch == 0xFFFF`) `.aos`, `.aui`, `.adm`, or `.aep` module
/// is launched. Receives `(module_base_va, module_len, orig_ctx_va)`.
#[no_mangle]
#[link_section = ".text._bridge_entry"]
pub extern "C" fn _bridge_entry(module_base_va: u64, module_len: u64, orig_ctx_va: u64) -> ! {
    let _ = install_default_bridge_api();
    let exit_code = if module_base_va == 0 || module_len == 0 {
        (-4i64) as u64
    } else {
        let payload =
            unsafe { core::slice::from_raw_parts(module_base_va as *const u8, module_len as usize) };
        match execute_universal_module(payload, orig_ctx_va) {
            Ok(rc) => rc,
            Err(_) => (-9i64) as u64,
        }
    };
    sys_exit(exit_code);
}
