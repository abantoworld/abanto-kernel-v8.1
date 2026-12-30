//! ABANTO Universal Middle Layer (`abanto-bridge`)
//!
//! Strictly `#![no_std]`, zero-heap (`core` only), and zero external crate dependencies.
//! Sits strictly between `abanto-kernel.akb` (Ring-0 / EL1) and universal `.aos`,
//! `.aui`, `.adm`, and `.aep` modules (Ring-3 / EL0), providing:
//! - [`api`]: Portable vDSO [`AbantoBridgeApi`] syscall, MMIO, DMA, IRQ & Grant proxy.
//! - [`uir`]: Zero-copy `Abanto-UIR` 64-bit register bytecode parser (`b"AUIR"`).
//! - [`verifier`]: `O(N)` linear-time static bounds, register, jump, and capability verifier.
//! - [`emit_x86_64`] & [`emit_aarch64`]: Deterministic zero-heap AOT native code emitters.
//! - [`runtime`]: `W^X` (Write-then-Execute) loader & `_bridge_entry` Ring-3 / EL0 trampoline.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod api;
pub mod emit_aarch64;
pub mod emit_x86_64;
pub mod runtime;
pub mod uir;
pub mod verifier;

pub use abanto_abi::bridge::{
    AbantoBridgeApi, UirHeader, UirInsn, UirOp, ABANTO_BRIDGE_BASE_VA, ABANTO_BRIDGE_MAGIC,
    ABANTO_BRIDGE_VERSION, MAGIC_AUIR,
};
pub use api::{default_bridge_api, install_default_bridge_api};
pub use runtime::{
    _bridge_entry, execute_universal_module, translate_uir_to_host, BridgeExecError,
    UirApiTrampolineFn, UirEntryFn, UirSysTrampolineFn,
};
pub use uir::{parse_uir, UirModule, UirParseError};
pub use verifier::{verify_uir, VerifyError, VerifyReport};
