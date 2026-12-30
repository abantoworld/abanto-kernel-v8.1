//! AArch64 (ARM64) Architecture Backend & HAL Trait Implementations
//!
//! Pure `#![no_std]` foundation using `VBAR_EL1` exceptions, `ERET` EL0 entry,
//! `CNTVCT_EL0` monotonic timer, GICv2/v3 interrupt controller, PL011 UART,
//! `TTBR0_EL1`/`TTBR1_EL1`/`MAIR_EL1`/`TCR_EL1` paging, and PSCI `CPU_ON` SMP.

pub mod cpu;
pub mod dtb;
pub mod exceptions;
pub mod gic;
pub mod paging;
pub mod pl011;
pub mod smp;

use crate::hal::{
    ConsoleHal, CpuHal, InterruptHal, MmuHal, PageFlags, PortIoHal, TrapFrameOps,
};

/// SPSR_EL1 value for EL0t (`M[3:0] = 0b0000`) with IRQ/FIQ/SError/Debug unmasked.
pub const SPSR_EL0T_UNMASKED: u64 = 0x0;

impl TrapFrameOps for cpu::TrapFrame {
    #[inline(always)]
    fn ip(&self) -> u64 {
        self.elr_el1
    }
    #[inline(always)]
    fn set_ip(&mut self, value: u64) {
        self.elr_el1 = value;
    }

    #[inline(always)]
    fn sp(&self) -> u64 {
        self.sp_el0
    }
    #[inline(always)]
    fn set_sp(&mut self, value: u64) {
        self.sp_el0 = value;
    }

    #[inline(always)]
    fn syscall_num(&self) -> u64 {
        self.x[8]
    }
    #[inline(always)]
    fn set_syscall_num(&mut self, value: u64) {
        self.x[8] = value;
    }

    #[inline(always)]
    fn arg0(&self) -> u64 {
        self.x[0]
    }
    #[inline(always)]
    fn set_arg0(&mut self, value: u64) {
        self.x[0] = value;
    }

    #[inline(always)]
    fn arg1(&self) -> u64 {
        self.x[1]
    }
    #[inline(always)]
    fn set_arg1(&mut self, value: u64) {
        self.x[1] = value;
    }

    #[inline(always)]
    fn arg2(&self) -> u64 {
        self.x[2]
    }
    #[inline(always)]
    fn set_arg2(&mut self, value: u64) {
        self.x[2] = value;
    }

    #[inline(always)]
    fn arg3(&self) -> u64 {
        self.x[3]
    }
    #[inline(always)]
    fn set_arg3(&mut self, value: u64) {
        self.x[3] = value;
    }

    #[inline(always)]
    fn ret_val(&self) -> u64 {
        self.x[0]
    }
    #[inline(always)]
    fn set_ret_val(&mut self, value: u64) {
        self.x[0] = value;
    }

    #[inline(always)]
    fn is_user_mode(&self) -> bool {
        (self.spsr_el1 & 0x0F) == 0
    }

    #[inline(always)]
    fn init_user_entry(
        &mut self,
        entry_ip: u64,
        user_sp: u64,
        arg0: u64,
        _allow_io_privilege: bool,
    ) {
        self.elr_el1 = entry_ip;
        self.sp_el0 = user_sp;
        self.x[0] = arg0;
        self.spsr_el1 = SPSR_EL0T_UNMASKED;
    }
}

/// Zero-sized marker type binding all pure HAL traits to the AArch64 backend.
pub struct Aarch64Hal;

impl CpuHal for Aarch64Hal {
    type Frame = cpu::TrapFrame;

    #[inline(always)]
    fn halt_forever() -> ! {
        cpu::halt_forever()
    }

    #[inline(always)]
    unsafe fn halt_until_irq() {
        unsafe { cpu::halt_until_irq() }
    }

    #[inline(always)]
    unsafe fn wait_for_irq_wake() {
        unsafe { cpu::wait_for_irq_wake() }
    }

    #[inline(always)]
    fn read_timestamp() -> u64 {
        cpu::read_cntvct()
    }

    #[inline(always)]
    fn interrupts_enabled() -> bool {
        cpu::interrupts_enabled()
    }

    #[inline(always)]
    unsafe fn save_irq_disable() -> u64 {
        unsafe { cpu::save_daif_disable() }
    }

    #[inline(always)]
    unsafe fn restore_irq_state(saved_state: u64) {
        unsafe { cpu::restore_daif(saved_state) }
    }

    #[inline(always)]
    fn current_cpu_id() -> u32 {
        smp::current_cpu_id()
    }

    #[inline(always)]
    unsafe fn enter_user_trapframe(
        root_table_val: u64,
        cpu_local_ptr: u64,
        frame: &Self::Frame,
    ) -> ! {
        unsafe { cpu::enter_el0_trapframe(root_table_val, cpu_local_ptr, frame) }
    }

    #[inline(always)]
    fn user_exit_trampoline() -> &'static [u8] {
        // mov x8, #60 (SYS_EXIT); svc #0
        const STUB: [u8; 8] = [0x88, 0x07, 0x80, 0xD2, 0x01, 0x00, 0x00, 0xD4];
        &STUB
    }
}

impl InterruptHal for Aarch64Hal {
    fn init_bsp_controller() -> u32 {
        gic::init_bsp_gic()
    }

    fn enable_on_core() {
        gic::enable_cpu_interface();
    }

    fn is_in_service(irq_id: u32) -> bool {
        gic::is_in_service(irq_id)
    }

    fn eoi(irq_id: u32) {
        gic::eoi(irq_id);
    }

    fn send_ipi(dest_cpu_hw_id: u32, vector: u8) {
        gic::send_sgi(dest_cpu_hw_id, vector);
    }

    fn broadcast_tlb_shootdown(root_phys: u64, context_id: u16, vaddr: u64) {
        gic::broadcast_tlb_shootdown(root_phys, context_id, vaddr);
    }

    fn process_local_tlb_shootdown() {
        gic::process_local_tlb_shootdown();
    }

    fn high_res_timer_active() -> bool {
        gic::generic_timer_active()
    }

    fn arm_timer_ms(ms: u64) {
        gic::arm_generic_timer_ms(ms);
    }

    fn disarm_timer() {
        gic::disarm_generic_timer();
    }

    fn controller_mode_name() -> &'static str {
        gic::controller_mode_name()
    }

    fn timer_mode_name() -> &'static str {
        gic::timer_mode_name()
    }
}

impl MmuHal for Aarch64Hal {
    fn read_root_table() -> u64 {
        paging::read_ttbr0()
    }

    unsafe fn write_root_table(root_phys: u64) {
        unsafe { paging::write_ttbr0(root_phys) }
    }

    fn flush_page(vaddr: u64) {
        paging::flush_page(vaddr);
    }

    fn flush_context(context_id: u16) {
        paging::flush_asid(context_id);
    }

    fn flush_all() {
        paging::flush_all();
    }

    fn switch_root(root_phys: u64, context_id: u16, no_flush: bool) {
        paging::switch_root_table(root_phys, context_id, no_flush);
    }

    fn translate_flags(flags: PageFlags) -> u64 {
        paging::translate_page_flags(flags)
    }
}

impl ConsoleHal for Aarch64Hal {
    fn init() {
        pl011::init();
    }

    fn write_byte(byte: u8) {
        pl011::write_byte(byte);
    }

    fn write_bytes(bytes: &[u8]) {
        pl011::write_bytes(bytes);
    }

    fn read_byte_nonblocking() -> Option<u8> {
        pl011::read_byte_nonblocking()
    }

    fn arm_irq() {
        pl011::arm_irq();
    }

    fn on_irq() {
        pl011::on_irq();
    }
}

impl PortIoHal for Aarch64Hal {
    #[inline(always)]
    unsafe fn inb(_port: u16) -> u8 {
        0
    }
    #[inline(always)]
    unsafe fn outb(_port: u16, _val: u8) {}
    #[inline(always)]
    unsafe fn inw(_port: u16) -> u16 {
        0
    }
    #[inline(always)]
    unsafe fn outw(_port: u16, _val: u16) {}
    #[inline(always)]
    unsafe fn inl(_port: u16) -> u32 {
        0
    }
    #[inline(always)]
    unsafe fn outl(_port: u16, _val: u32) {}
}
