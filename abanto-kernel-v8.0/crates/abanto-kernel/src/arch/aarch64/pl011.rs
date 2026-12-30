//! ARM PrimeCell PL011 & NS16550A MMIO UART Serial Console Driver (`crates/abanto-kernel/src/arch/aarch64/pl011.rs`)

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

/// Default QEMU `virt` machine PL011 physical base (override via DTB/ACPI SPCR).
pub const QEMU_VIRT_PL011_PHYS: u64 = 0x0900_0000;

const UART_DR: usize = 0x00;
const UART_FR: usize = 0x18;
const UART_IMSC: usize = 0x38;
const UART_ICR: usize = 0x44;
const UART_FR_RXFE: u32 = 1 << 4;
const UART_FR_TXFF: u32 = 1 << 5;

// 16550 / Synopsys DW APB UART registers (indexed via `reg << shift`)
const NS16550_RBR_THR: usize = 0;
const NS16550_IER: usize = 1;
const NS16550_IIR: usize = 2;
const NS16550_LSR: usize = 5;
const NS16550_LSR_DR: u8 = 1 << 0;
const NS16550_LSR_THRE: u8 = 1 << 5;

static PL011_BASE: AtomicU64 = AtomicU64::new(0);
static UART_IS_NS16550: AtomicBool = AtomicBool::new(false);
static UART_REG_SHIFT: AtomicU8 = AtomicU8::new(0);

pub fn set_mmio_base(virt_base: u64) {
    PL011_BASE.store(virt_base, Ordering::Release);
}

pub fn set_uart_mode(is_ns16550: bool, reg_shift: u8) {
    UART_IS_NS16550.store(is_ns16550, Ordering::Release);
    UART_REG_SHIFT.store(reg_shift.min(4), Ordering::Release);
}

pub fn uart_mode_name() -> &'static str {
    if UART_IS_NS16550.load(Ordering::Acquire) {
        "NS16550A-MMIO"
    } else {
        "PL011"
    }
}

#[inline(always)]
unsafe fn ns_read(base: u64, reg: usize, shift: u8) -> u8 {
    let addr = base + ((reg as u64) << shift);
    if shift >= 2 {
        unsafe { (core::ptr::read_volatile(addr as *const u32) & 0xFF) as u8 }
    } else {
        unsafe { core::ptr::read_volatile(addr as *const u8) }
    }
}

#[inline(always)]
unsafe fn ns_write(base: u64, reg: usize, shift: u8, val: u8) {
    let addr = base + ((reg as u64) << shift);
    if shift >= 2 {
        unsafe { core::ptr::write_volatile(addr as *mut u32, val as u32) };
    } else {
        unsafe { core::ptr::write_volatile(addr as *mut u8, val) };
    }
}

pub fn init() {
    let base = PL011_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    if UART_IS_NS16550.load(Ordering::Acquire) {
        let shift = UART_REG_SHIFT.load(Ordering::Acquire);
        unsafe {
            let _ = ns_read(base, NS16550_IIR, shift);
            ns_write(base, NS16550_IER, shift, 0);
        }
    } else {
        unsafe {
            // Clear pending interrupts; keep UART enabled as initialized by firmware/QEMU.
            core::ptr::write_volatile((base + UART_ICR as u64) as *mut u32, 0x7FF);
        }
    }
}

#[inline]
pub fn write_byte(byte: u8) {
    let base = PL011_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    if UART_IS_NS16550.load(Ordering::Acquire) {
        let shift = UART_REG_SHIFT.load(Ordering::Acquire);
        unsafe {
            let mut spins = 0u32;
            while (ns_read(base, NS16550_LSR, shift) & NS16550_LSR_THRE) == 0 && spins < 65_536 {
                core::hint::spin_loop();
                spins += 1;
            }
            ns_write(base, NS16550_RBR_THR, shift, byte);
        }
        return;
    }
    unsafe {
        let mut spins = 0u32;
        while (core::ptr::read_volatile((base + UART_FR as u64) as *const u32) & UART_FR_TXFF) != 0
            && spins < 65_536
        {
            core::hint::spin_loop();
            spins += 1;
        }
        core::ptr::write_volatile((base + UART_DR as u64) as *mut u32, byte as u32);
    }
}

pub fn write_bytes(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' {
            write_byte(b'\r');
        }
        write_byte(b);
    }
}

pub fn read_byte_nonblocking() -> Option<u8> {
    let base = PL011_BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    if UART_IS_NS16550.load(Ordering::Acquire) {
        let shift = UART_REG_SHIFT.load(Ordering::Acquire);
        unsafe {
            if (ns_read(base, NS16550_LSR, shift) & NS16550_LSR_DR) == 0 {
                return None;
            }
            return Some(ns_read(base, NS16550_RBR_THR, shift));
        }
    }
    unsafe {
        if (core::ptr::read_volatile((base + UART_FR as u64) as *const u32) & UART_FR_RXFE) != 0 {
            return None;
        }
        Some((core::ptr::read_volatile((base + UART_DR as u64) as *const u32) & 0xFF) as u8)
    }
}

pub fn arm_irq() {
    let base = PL011_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    if UART_IS_NS16550.load(Ordering::Acquire) {
        let shift = UART_REG_SHIFT.load(Ordering::Acquire);
        unsafe {
            ns_write(base, NS16550_IER, shift, 0x01);
        }
    } else {
        unsafe {
            core::ptr::write_volatile((base + UART_IMSC as u64) as *mut u32, 1 << 4);
        }
    }
}

pub fn on_irq() {
    let base = PL011_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    if UART_IS_NS16550.load(Ordering::Acquire) {
        let shift = UART_REG_SHIFT.load(Ordering::Acquire);
        unsafe {
            let _ = ns_read(base, NS16550_IIR, shift);
        }
    } else {
        unsafe {
            core::ptr::write_volatile((base + UART_ICR as u64) as *mut u32, 1 << 4);
        }
    }
}

pub struct SerialWriter;

impl core::fmt::Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = core::writeln!($crate::arch::serial::SerialWriter, $($arg)*);
    }};
}
