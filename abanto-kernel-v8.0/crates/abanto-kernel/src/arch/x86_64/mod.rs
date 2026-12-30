//! x86_64 Architecture Implementation & HAL Trait Bindings

pub mod apic;
pub mod cpu;
pub mod idt;
pub mod serial;
pub mod smp;

use crate::hal::{
    ConsoleHal, CpuHal, InterruptHal, MmuHal, PageFlags, PortIoHal, TrapFrameOps,
};

/// Zero-sized marker type binding the pure `x86_64` implementation to the kernel HAL traits.
pub struct X86_64Hal;

impl TrapFrameOps for cpu::TrapFrame {
    #[inline(always)]
    fn ip(&self) -> u64 {
        self.rip
    }

    #[inline(always)]
    fn set_ip(&mut self, value: u64) {
        self.rip = value;
        self.rcx = value;
    }

    #[inline(always)]
    fn sp(&self) -> u64 {
        self.rsp
    }

    #[inline(always)]
    fn set_sp(&mut self, value: u64) {
        self.rsp = value;
    }

    #[inline(always)]
    fn syscall_num(&self) -> u64 {
        self.rax
    }

    #[inline(always)]
    fn set_syscall_num(&mut self, value: u64) {
        self.rax = value;
    }

    #[inline(always)]
    fn arg0(&self) -> u64 {
        self.rdi
    }

    #[inline(always)]
    fn set_arg0(&mut self, value: u64) {
        self.rdi = value;
    }

    #[inline(always)]
    fn arg1(&self) -> u64 {
        self.rsi
    }

    #[inline(always)]
    fn set_arg1(&mut self, value: u64) {
        self.rsi = value;
    }

    #[inline(always)]
    fn arg2(&self) -> u64 {
        self.rdx
    }

    #[inline(always)]
    fn set_arg2(&mut self, value: u64) {
        self.rdx = value;
    }

    #[inline(always)]
    fn arg3(&self) -> u64 {
        self.r10
    }

    #[inline(always)]
    fn set_arg3(&mut self, value: u64) {
        self.r10 = value;
    }

    #[inline(always)]
    fn ret_val(&self) -> u64 {
        self.rax
    }

    #[inline(always)]
    fn set_ret_val(&mut self, value: u64) {
        self.rax = value;
    }

    #[inline(always)]
    fn is_user_mode(&self) -> bool {
        (self.cs & 3) == 3
    }

    #[inline(always)]
    fn init_user_entry(
        &mut self,
        entry_ip: u64,
        user_sp: u64,
        arg0: u64,
        allow_io_privilege: bool,
    ) {
        let rflags = if allow_io_privilege { 0x3202 } else { 0x202 };
        *self = cpu::TrapFrame::ZERO;
        self.rip = entry_ip;
        self.rcx = entry_ip;
        self.rsp = user_sp;
        self.rdi = arg0;
        self.rflags = rflags;
        self.r11 = rflags;
        self.cs = cpu::USER_CS as u64;
        self.ss = cpu::USER_DS as u64;
    }
}

impl CpuHal for X86_64Hal {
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
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            core::arch::x86_64::_rdtsc()
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        {
            0
        }
    }

    #[inline(always)]
    fn interrupts_enabled() -> bool {
        cpu::interrupts_enabled()
    }

    #[inline(always)]
    unsafe fn save_irq_disable() -> u64 {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            let rflags: u64;
            core::arch::asm!(
                "pushfq; pop {}; cli",
                out(reg) rflags,
                options(nomem, preserves_flags)
            );
            rflags
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        {
            0
        }
    }

    #[inline(always)]
    unsafe fn restore_irq_state(saved_state: u64) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        if (saved_state & 0x200) != 0 {
            unsafe {
                core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        let _ = saved_state;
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
        unsafe { cpu::enter_ring3_trapframe(root_table_val, cpu_local_ptr, frame) }
    }

    #[inline(always)]
    fn user_exit_trampoline() -> &'static [u8] {
        // mov rdi, rax; mov eax, 60 (SYS_EXIT); syscall
        const STUB: [u8; 10] = [0x48, 0x89, 0xC7, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05];
        &STUB
    }
}

impl InterruptHal for X86_64Hal {
    #[inline(always)]
    fn init_bsp_controller() -> u32 {
        apic::init_bsp_apic()
    }

    #[inline(always)]
    fn enable_on_core() {
        apic::enable_lapic_on_core()
    }

    #[inline(always)]
    fn is_in_service(irq_id: u32) -> bool {
        apic::is_lapic_in_service(irq_id as u8)
    }

    #[inline(always)]
    fn eoi(_irq_id: u32) {
        apic::lapic_eoi()
    }

    #[inline(always)]
    fn send_ipi(dest_cpu_hw_id: u32, vector: u8) {
        apic::send_ipi(dest_cpu_hw_id, vector)
    }

    #[inline(always)]
    fn broadcast_tlb_shootdown(root_phys: u64, context_id: u16, vaddr: u64) {
        apic::broadcast_tlb_shootdown(root_phys, context_id, vaddr)
    }

    #[inline(always)]
    fn process_local_tlb_shootdown() {
        apic::process_local_tlb_shootdown()
    }

    #[inline(always)]
    fn high_res_timer_active() -> bool {
        apic::tsc_deadline_active()
    }

    #[inline(always)]
    fn arm_timer_ms(ms: u64) {
        apic::arm_chronopulse_ms(ms)
    }

    #[inline(always)]
    fn disarm_timer() {
        apic::disarm_chronopulse()
    }

    #[inline(always)]
    fn controller_mode_name() -> &'static str {
        apic::apic_mode_name()
    }

    #[inline(always)]
    fn timer_mode_name() -> &'static str {
        apic::chronopulse_mode_name()
    }
}

impl MmuHal for X86_64Hal {
    #[inline(always)]
    fn read_root_table() -> u64 {
        crate::mm::paging::read_cr3()
    }

    #[inline(always)]
    unsafe fn write_root_table(root_phys: u64) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) root_phys, options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        let _ = root_phys;
    }

    #[inline(always)]
    fn flush_page(vaddr: u64) {
        crate::mm::paging::invlpg(vaddr)
    }

    #[inline(always)]
    fn flush_context(context_id: u16) {
        crate::mm::paging::invpcid_single_context(context_id)
    }

    #[inline(always)]
    fn flush_all() {
        crate::mm::paging::flush_tlb_all()
    }

    #[inline(always)]
    fn switch_root(root_phys: u64, context_id: u16, no_flush: bool) {
        crate::mm::paging::switch_cr3(root_phys, context_id, no_flush)
    }

    #[inline(always)]
    fn translate_flags(flags: PageFlags) -> u64 {
        use crate::mm::paging::*;
        let mut raw = 0u64;
        if flags.contains(PageFlags::PRESENT) {
            raw |= FLAG_PRESENT;
        }
        if flags.contains(PageFlags::WRITE) {
            raw |= FLAG_WRITABLE;
        }
        if flags.contains(PageFlags::USER) {
            raw |= FLAG_USER;
        }
        if !flags.contains(PageFlags::EXEC) {
            raw |= FLAG_NO_EXECUTE;
        }
        if flags.contains(PageFlags::DEVICE) {
            raw |= FLAG_CACHE_DISABLE;
        }
        if flags.contains(PageFlags::WRITE_THROUGH) {
            raw |= FLAG_WRITE_THROUGH;
        }
        if flags.contains(PageFlags::WRITE_COMBINING) {
            if flags.contains(PageFlags::HUGE_1G) {
                raw |= write_combining_flags_1g();
            } else if flags.contains(PageFlags::HUGE_2M) {
                raw |= write_combining_flags_2m();
            } else {
                raw |= write_combining_flags();
            }
        }
        if flags.contains(PageFlags::BORROWED) {
            raw |= FLAG_BORROWED;
        }
        if flags.contains(PageFlags::HUGE_2M) {
            raw |= FLAG_HUGE_2M;
        }
        if flags.contains(PageFlags::HUGE_1G) {
            raw |= FLAG_HUGE_1G;
        }
        raw
    }
}

impl ConsoleHal for X86_64Hal {
    #[inline(always)]
    fn init() {
        serial::init_com1()
    }

    #[inline(always)]
    fn write_byte(byte: u8) {
        serial::write_byte(byte)
    }

    #[inline(always)]
    fn write_bytes(bytes: &[u8]) {
        serial::write_bytes(bytes)
    }

    #[inline(always)]
    fn read_byte_nonblocking() -> Option<u8> {
        serial::read_byte_nonblocking()
    }

    #[inline(always)]
    fn arm_irq() {
        serial::arm_serial_irq()
    }

    #[inline(always)]
    fn on_irq() {
        serial::on_serial_irq()
    }
}

impl PortIoHal for X86_64Hal {
    #[inline(always)]
    unsafe fn inb(port: u16) -> u8 {
        unsafe { serial::inb(port) }
    }

    #[inline(always)]
    unsafe fn outb(port: u16, val: u8) {
        unsafe { serial::outb(port, val) }
    }

    #[inline(always)]
    unsafe fn inw(port: u16) -> u16 {
        unsafe { serial::inw(port) }
    }

    #[inline(always)]
    unsafe fn outw(port: u16, val: u16) {
        unsafe { serial::outw(port, val) }
    }

    #[inline(always)]
    unsafe fn inl(port: u16) -> u32 {
        unsafe { serial::inl(port) }
    }

    #[inline(always)]
    unsafe fn outl(port: u16, val: u32) {
        unsafe { serial::outl(port, val) }
    }
}
