//! Pure Hardware Abstraction Layer (`crates/abanto-kernel/src/hal/mod.rs`)
//!
//! Defines architecture-independent hardware traits (`PageFlags`, `TrapFrameOps`,
//! `CpuHal`, `InterruptHal`, `MmuHal`, `ConsoleHal`, `PortIoHal`) using strictly
//! `#![no_std]` `core` with zero external crates and zero runtime vtable overhead.

/// Architecture-independent virtual memory mapping flags translated by each
/// architecture's [`MmuHal`] implementation into native PTE/block descriptors.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct PageFlags(pub u64);

impl PageFlags {
    pub const EMPTY: Self = Self(0);
    pub const PRESENT: Self = Self(1 << 0);
    pub const READ: Self = Self(1 << 1);
    pub const WRITE: Self = Self(1 << 2);
    pub const EXEC: Self = Self(1 << 3);
    pub const USER: Self = Self(1 << 4);
    pub const DEVICE: Self = Self(1 << 5);
    pub const WRITE_COMBINING: Self = Self(1 << 6);
    pub const WRITE_THROUGH: Self = Self(1 << 7);
    pub const BORROWED: Self = Self(1 << 8);
    pub const HUGE_2M: Self = Self(1 << 9);
    pub const HUGE_1G: Self = Self(1 << 10);

    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline(always)]
    pub const fn kernel_rx() -> Self {
        Self(Self::PRESENT.0 | Self::READ.0 | Self::EXEC.0)
    }

    #[inline(always)]
    pub const fn kernel_rw_nx() -> Self {
        Self(Self::PRESENT.0 | Self::READ.0 | Self::WRITE.0)
    }

    #[inline(always)]
    pub const fn user_rx() -> Self {
        Self(Self::PRESENT.0 | Self::READ.0 | Self::EXEC.0 | Self::USER.0)
    }

    #[inline(always)]
    pub const fn user_ro() -> Self {
        Self(Self::PRESENT.0 | Self::READ.0 | Self::USER.0)
    }

    #[inline(always)]
    pub const fn user_rw_nx() -> Self {
        Self(Self::PRESENT.0 | Self::READ.0 | Self::WRITE.0 | Self::USER.0)
    }

    #[inline(always)]
    pub const fn device_rw_nx() -> Self {
        Self(Self::PRESENT.0 | Self::READ.0 | Self::WRITE.0 | Self::DEVICE.0)
    }
}

/// Architecture-independent accessors over a saved user/kernel exception or syscall trap frame.
pub trait TrapFrameOps: Copy {
    fn ip(&self) -> u64;
    fn set_ip(&mut self, value: u64);

    fn sp(&self) -> u64;
    fn set_sp(&mut self, value: u64);

    fn syscall_num(&self) -> u64;
    fn set_syscall_num(&mut self, value: u64);

    fn arg0(&self) -> u64;
    fn set_arg0(&mut self, value: u64);

    fn arg1(&self) -> u64;
    fn set_arg1(&mut self, value: u64);

    fn arg2(&self) -> u64;
    fn set_arg2(&mut self, value: u64);

    fn arg3(&self) -> u64;
    fn set_arg3(&mut self, value: u64);

    fn ret_val(&self) -> u64;
    fn set_ret_val(&mut self, value: u64);

    fn is_user_mode(&self) -> bool;

    /// Initializes the frame for entering an unprivileged user domain (Ring-3 / EL0).
    /// When `allow_io_privilege` is true on architectures supporting user I/O rings (e.g.
    /// x86_64 `.adm` drivers), enables hardware I/O privilege level accordingly.
    fn init_user_entry(
        &mut self,
        entry_ip: u64,
        user_sp: u64,
        arg0: u64,
        allow_io_privilege: bool,
    );
}

/// Core CPU execution control, timestamp counter, interrupt masking, and privilege transitions.
pub trait CpuHal {
    type Frame: TrapFrameOps;

    fn halt_forever() -> !;
    /// # Safety
    /// Caller must be in privileged mode with maskable interrupts disabled.
    unsafe fn halt_until_irq();
    /// # Safety
    /// Caller must be in privileged mode with maskable interrupts disabled.
    unsafe fn wait_for_irq_wake();
    fn read_timestamp() -> u64;
    fn interrupts_enabled() -> bool;
    /// # Safety
    /// Caller must pair every call with [`Self::restore_irq_state`] on the same core.
    unsafe fn save_irq_disable() -> u64;
    /// # Safety
    /// `saved_state` must originate from a prior [`Self::save_irq_disable`] call on this core.
    unsafe fn restore_irq_state(saved_state: u64);
    fn current_cpu_id() -> u32;
    /// # Safety
    /// Caller must ensure `root_table_val` maps `frame.ip()` and `frame.sp()` with user rights.
    unsafe fn enter_user_trapframe(
        root_table_val: u64,
        cpu_local_ptr: u64,
        frame: &Self::Frame,
    ) -> !;
    /// Returns the architecture-native unprivileged exit trampoline bytes mapped at
    /// `ADM_RETURN_STUB_VA` / `AEP_RETURN_STUB_VA`.
    fn user_exit_trampoline() -> &'static [u8];
}

/// Interrupt controller, preemption timer, IPI, and cross-core TLB shootdown abstraction.
pub trait InterruptHal {
    fn init_bsp_controller() -> u32;
    fn enable_on_core();
    fn is_in_service(irq_id: u32) -> bool;
    fn eoi(irq_id: u32);
    fn send_ipi(dest_cpu_hw_id: u32, vector: u8);
    fn broadcast_tlb_shootdown(root_phys: u64, context_id: u16, vaddr: u64);
    fn process_local_tlb_shootdown();
    fn high_res_timer_active() -> bool;
    fn arm_timer_ms(ms: u64);
    fn disarm_timer();
    fn controller_mode_name() -> &'static str;
    fn timer_mode_name() -> &'static str;
}

/// Hardware Memory Management Unit (MMU) root table and TLB invalidation operations.
pub trait MmuHal {
    fn read_root_table() -> u64;
    /// # Safety
    /// Caller must pass a valid, aligned root page-table physical address with kernel mappings.
    unsafe fn write_root_table(root_phys: u64);
    fn flush_page(vaddr: u64);
    fn flush_context(context_id: u16);
    fn flush_all();
    fn switch_root(root_phys: u64, context_id: u16, no_flush: bool);
    fn translate_flags(flags: PageFlags) -> u64;
}

/// Minimal early-boot and panic-safe kernel serial console abstraction.
pub trait ConsoleHal {
    fn init();
    fn write_byte(byte: u8);
    fn write_bytes(bytes: &[u8]);
    fn read_byte_nonblocking() -> Option<u8>;
    fn arm_irq();
    fn on_irq();
}

/// Legacy x86-style port I/O abstraction. Non-port architectures (e.g. AArch64)
/// provide safe no-op implementations returning `0`.
pub trait PortIoHal {
    /// # Safety
    /// Caller must ensure `port` is valid for an 8-bit hardware port read.
    unsafe fn inb(port: u16) -> u8;
    /// # Safety
    /// Caller must ensure `port` and `val` are valid for an 8-bit hardware port write.
    unsafe fn outb(port: u16, val: u8);
    /// # Safety
    /// Caller must ensure `port` is valid for a 16-bit hardware port read.
    unsafe fn inw(port: u16) -> u16;
    /// # Safety
    /// Caller must ensure `port` and `val` are valid for a 16-bit hardware port write.
    unsafe fn outw(port: u16, val: u16);
    /// # Safety
    /// Caller must ensure `port` is valid for a 32-bit hardware port read.
    unsafe fn inl(port: u16) -> u32;
    /// # Safety
    /// Caller must ensure `port` and `val` are valid for a 32-bit hardware port write.
    unsafe fn outl(port: u16, val: u32);
}

#[cfg(target_arch = "x86_64")]
pub type ActiveHal = crate::arch::x86_64::X86_64Hal;

#[cfg(target_arch = "aarch64")]
pub type ActiveHal = crate::arch::aarch64::Aarch64Hal;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub struct FallbackHal;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub type ActiveHal = FallbackHal;

/// Returns the Abanto ABI `target_arch` identifier for the currently compiled kernel.
/// Matches `abanto_abi::module_lifecycle::ABANTO_ARCH_*`.
#[inline(always)]
pub const fn current_arch_id() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        abanto_abi::module_lifecycle::ABANTO_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        abanto_abi::module_lifecycle::ABANTO_ARCH_AARCH64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        abanto_abi::module_lifecycle::ABANTO_ARCH_LEGACY_X64
    }
}

#[inline(always)]
pub fn read_timestamp() -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as CpuHal>::read_timestamp()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[inline(always)]
pub fn interrupts_enabled() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as CpuHal>::interrupts_enabled()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// # Safety
/// Must be paired with [`restore_irq_state`] on the same core.
#[inline(always)]
pub unsafe fn save_irq_disable() -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as CpuHal>::save_irq_disable()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// # Safety
/// `saved` must originate from [`save_irq_disable`] on the same core.
#[inline(always)]
pub unsafe fn restore_irq_state(saved: u64) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as CpuHal>::restore_irq_state(saved);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = saved;
}

#[inline(always)]
pub fn halt_forever() -> ! {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as CpuHal>::halt_forever()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    loop {
        core::hint::spin_loop();
    }
}

/// # Safety
/// Caller must be in privileged mode with maskable interrupts disabled.
#[inline(always)]
pub unsafe fn halt_until_irq() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as CpuHal>::halt_until_irq();
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::hint::spin_loop();
}

/// # Safety
/// Caller must be in privileged mode with maskable interrupts disabled.
#[inline(always)]
pub unsafe fn wait_for_irq_wake() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as CpuHal>::wait_for_irq_wake();
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::hint::spin_loop();
}

#[inline(always)]
pub fn current_cpu_id() -> u32 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as CpuHal>::current_cpu_id()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[inline(always)]
pub fn process_local_tlb_shootdown() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as InterruptHal>::process_local_tlb_shootdown();
    }
}

#[inline(always)]
pub fn broadcast_tlb_shootdown(root_phys: u64, context_id: u16, vaddr: u64) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as InterruptHal>::broadcast_tlb_shootdown(root_phys, context_id, vaddr);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = (root_phys, context_id, vaddr);
}

#[inline(always)]
pub fn high_res_timer_active() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as InterruptHal>::high_res_timer_active()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

#[inline(always)]
pub fn arm_timer_ms(ms: u64) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as InterruptHal>::arm_timer_ms(ms);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = ms;
}

#[inline(always)]
pub fn disarm_timer() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as InterruptHal>::disarm_timer();
    }
}

#[inline(always)]
pub fn read_root_table() -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as MmuHal>::read_root_table()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// # Safety
/// Caller must pass a valid, page-aligned root page-table physical address.
#[inline(always)]
pub unsafe fn write_root_table(root_phys: u64) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as MmuHal>::write_root_table(root_phys);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = root_phys;
}

#[inline(always)]
pub fn flush_page(vaddr: u64) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as MmuHal>::flush_page(vaddr);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = vaddr;
}

#[inline(always)]
pub fn flush_context(context_id: u16) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as MmuHal>::flush_context(context_id);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = context_id;
}

#[inline(always)]
pub fn flush_all() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as MmuHal>::flush_all();
    }
}

#[inline(always)]
pub fn switch_root(root_phys: u64, context_id: u16, no_flush: bool) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as MmuHal>::switch_root(root_phys, context_id, no_flush);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = (root_phys, context_id, no_flush);
}

#[inline(always)]
pub fn write_console_bytes(bytes: &[u8]) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as ConsoleHal>::write_bytes(bytes);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = bytes;
}

/// # Safety
/// Caller must ensure `port` is valid for an 8-bit port read on x86_64.
#[inline(always)]
pub unsafe fn port_inb(port: u16) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as PortIoHal>::inb(port)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = port;
        0
    }
}

/// # Safety
/// Caller must ensure `port` and `val` are valid for an 8-bit port write on x86_64.
#[inline(always)]
pub unsafe fn port_outb(port: u16, val: u8) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as PortIoHal>::outb(port, val);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = (port, val);
}

/// # Safety
/// Caller must ensure `port` is valid for a 16-bit port read on x86_64.
#[inline(always)]
pub unsafe fn port_inw(port: u16) -> u16 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as PortIoHal>::inw(port)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = port;
        0
    }
}

/// # Safety
/// Caller must ensure `port` and `val` are valid for a 16-bit port write on x86_64.
#[inline(always)]
pub unsafe fn port_outw(port: u16, val: u16) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as PortIoHal>::outw(port, val);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = (port, val);
}

/// # Safety
/// Caller must ensure `port` is valid for a 32-bit port read on x86_64.
#[inline(always)]
pub unsafe fn port_inl(port: u16) -> u32 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as PortIoHal>::inl(port)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = port;
        0
    }
}

/// # Safety
/// Caller must ensure `port` and `val` are valid for a 32-bit port write on x86_64.
#[inline(always)]
pub unsafe fn port_outl(port: u16, val: u32) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        <ActiveHal as PortIoHal>::outl(port, val);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = (port, val);
}

/// Enters an unprivileged user domain (`Ring-3` / `EL0`) using the active architecture's
/// `TrapFrame` implementation.
///
/// # Safety
/// Caller must ensure `root_table_val` maps `frame.ip()` and `frame.sp()` with user permissions.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub unsafe fn enter_user_trapframe(
    root_table_val: u64,
    cpu_local_ptr: u64,
    frame: &<ActiveHal as CpuHal>::Frame,
) -> ! {
    unsafe {
        <ActiveHal as CpuHal>::enter_user_trapframe(root_table_val, cpu_local_ptr, frame)
    }
}

/// Returns the architecture-native Ring-3 / EL0 exit trampoline machine code.
#[inline(always)]
pub fn user_exit_trampoline() -> &'static [u8] {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        <ActiveHal as CpuHal>::user_exit_trampoline()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        &[]
    }
}
