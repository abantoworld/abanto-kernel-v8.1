//! Architecture dispatch module selecting `x86_64` or `aarch64` backends cleanly.

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{apic, cpu, idt, serial, smp};

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{cpu, gic as apic, paging as arch_paging, pl011 as serial, smp};
