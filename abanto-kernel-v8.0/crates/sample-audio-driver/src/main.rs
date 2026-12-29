//! Sample Hot-Plug Audio Driver Module (`audio.adm` v1 / `audio_v2.adm` v2)
//!
//! 100% `#![no_std]` Ring-3 `.adm` module packed into custom 32-byte `ADM8` format.
//! Exports `module_init(ctx)` and `module_unload(ctx)` executed in an isolated
//! Ring-3 CR3 sandbox provisioned by `abanto-kernel.akb`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::audio_ring::{AsutraAudioRing, AUDIO_RING_MAX_BYTES, AUDIO_RING_VA};
use abanto_abi::capability::CapabilityKind;
use abanto_abi::module_lifecycle::DriverContext;
use abanto_abi::syscall::{sys_audio_submit, sys_console_write};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    abanto_abi::syscall::sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut abanto_abi::module_lifecycle::DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    #[cfg(feature = "v2")]
    {
        d.driver_rev = 2;
    }
    #[cfg(not(feature = "v2"))]
    {
        d.driver_rev = 1;
    }

    d.status_flags = 0x1;

    // Seed Ring-3 isolated DMA ring descriptor if mapped
    if d.dma_cap.is_valid() && d.dma_cap.base_vaddr != 0 {
        let dma_hdr = d.dma_cap.base_vaddr as *mut u32;
        let tag = if d.driver_rev >= 2 { 0xAB80_A0D2 } else { 0xAB80_A0D1 };
        unsafe {
            core::ptr::write_volatile(dma_hdr, tag);
        }
        d.status_flags |= 0x2;
    }

    if d.mmio_cap.is_valid() && d.mmio_cap.base_vaddr != 0 {
        let _mmio_val = unsafe { core::ptr::read_volatile(d.mmio_cap.base_vaddr as *const u32) };
        d.status_flags |= 0x4;
    }

    // Bind lock-free 64 KiB AsutraAudioRing (`AUDIO_RING_VA`) and pump into HDA/AC97 DMA ring
    if d.audio_cap.is_valid()
        && d.audio_cap.kind == CapabilityKind::AudioPcmRing
        && d.audio_cap.base_vaddr == AUDIO_RING_VA
        && d.audio_cap.byte_len >= AUDIO_RING_MAX_BYTES as u64
    {
        let ring = unsafe { &mut *(d.audio_cap.base_vaddr as *mut AsutraAudioRing) };
        if ring.is_valid_header() {
            let mut drain_buf = [0u8; 256];
            let popped_bytes = ring.try_pop_frames(&mut drain_buf);
            if popped_bytes > 0
                && d.dma_cap.is_valid()
                && d.dma_cap.base_vaddr != 0
                && d.dma_cap.byte_len >= 64 + (popped_bytes as u64)
            {
                let dma_pcm = (d.dma_cap.base_vaddr + 64) as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(drain_buf.as_ptr(), dma_pcm, popped_bytes);
                    core::ptr::write_volatile(
                        (d.dma_cap.base_vaddr + 4) as *mut u32,
                        popped_bytes as u32,
                    );
                }
            }
            let frames = (popped_bytes / abanto_abi::audio_ring::AUDIO_FRAME_BYTES) as u64;
            let _ = sys_audio_submit(d.audio_cap.handle, frames, 1);
            d.status_flags |= 0x8;
        }
    }

    let msg = if cfg!(feature = "v2") {
        b"[ADM:audio] v2.0 HDA DSP live-initialized in Ring-3 CR3 sandbox.\n".as_slice()
    } else {
        b"[ADM:audio] v1.0 HDA Audio driver initialized in Ring-3 CR3 sandbox.\n".as_slice()
    };
    let _ = sys_console_write(d.console_cap.handle, msg);
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let d = unsafe { &mut *ctx };
    d.status_flags = 0;

    if d.dma_cap.is_valid() && d.dma_cap.base_vaddr != 0 {
        unsafe {
            core::ptr::write_volatile(d.dma_cap.base_vaddr as *mut u32, 0);
        }
    }

    if d.audio_cap.is_valid() && d.audio_cap.base_vaddr == AUDIO_RING_VA {
        let _ = sys_audio_submit(d.audio_cap.handle, 0, 1);
    }

    let _ = sys_console_write(
        d.console_cap.handle,
        b"[ADM:audio] module_unload() completed; DMA & IRQ quiesced.\n",
    );
    0
}
