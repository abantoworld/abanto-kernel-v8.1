//! Freestanding `#![no_std]` Ring-3 / EL0 runtime entry binary (`abanto-bridge-stub`)
//!
//! Linked at [`abanto_bridge::ABANTO_BRIDGE_BASE_VA`] via `bridge.ld` / `bridge-aarch64.ld`
//! and loaded by `abanto-uefi-boot` (`/boot/abanto-bridge-stub.bin`) into `abanto-kernel`
//! via `register_bridge_stub_image()`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

/// Secondary ELF symbol ensuring `rustc` links `libabanto_bridge.rlib` (`_bridge_entry`)
/// while `bridge.ld` places `_bridge_entry` at byte offset 0 (`ABANTO_BRIDGE_BASE_VA`).
#[no_mangle]
pub extern "C" fn _start(module_base_va: u64, module_len: u64, orig_ctx_va: u64) -> ! {
    abanto_bridge::_bridge_entry(module_base_va, module_len, orig_ctx_va)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    abanto_abi::syscall::sys_exit((-12i64) as u64)
}
