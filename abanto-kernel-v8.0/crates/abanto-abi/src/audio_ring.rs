//! Lock-Free SPSC Shared PCM Audio Ring (`AsutraAudioRing`, Kernel ABI v8.3)
//!
//! Shared zero-copy 64 KiB RW+NX ring buffer mapped at `AUDIO_RING_VA = 0x0000_0038_0000_0000`
//! between Ring-3 audio producers (dynamic `.adm` / `.aep` apps) and the hot-plugged `audio.adm`
//! Ring-3 driver (`sample-audio-driver`).
//! Strictly `#![no_std]`, zero-heap, page-aligned (`#[repr(C, align(4096))]`).

use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Canonical user-space VA where `AsutraAudioRing` is mapped (RW+NX, `FLAG_BORROWED`).
pub const AUDIO_RING_VA: u64 = 0x0000_0038_0000_0000;

/// Little-endian magic `"AAUD"` (`0x4455_4141`).
pub const AUDIO_RING_MAGIC: u32 = 0x4455_4141;
pub const AUDIO_RING_VERSION: u16 = 1;

/// Exact 64 KiB (`16 * 4096` bytes) ring allocation size.
pub const AUDIO_RING_MAX_BYTES: usize = 64 * 1024;
pub const AUDIO_RING_PAGES: usize = AUDIO_RING_MAX_BYTES / crate::PAGE_SIZE_4K;

/// Standard PCM parameters: 48 kHz stereo signed 16-bit little-endian (4 bytes/frame).
pub const AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;
pub const AUDIO_CHANNELS_STEREO: u16 = 2;
pub const AUDIO_FORMAT_PCM_S16LE: u16 = 1;
pub const AUDIO_FRAME_BYTES: usize = 4;

pub const AUDIO_RING_HEADER_BYTES: usize = 64;
pub const AUDIO_RING_DATA_BYTES: usize = AUDIO_RING_MAX_BYTES - AUDIO_RING_HEADER_BYTES;

/// Lock-free Single-Producer Single-Consumer 64 KiB PCM Audio Ring.
#[repr(C, align(4096))]
pub struct AsutraAudioRing {
    pub magic: u32,
    pub version: u16,
    pub channels: u16,
    pub sample_rate: u32,
    pub format: u16,
    pub flags: u16,
    pub data_bytes: u32,
    pub _pad0: u32,
    pub write_pos: AtomicU32,
    pub read_pos: AtomicU32,
    pub submitted_frames: AtomicU64,
    pub consumed_frames: AtomicU64,
    pub _hdr_pad: [u8; 16],
    pub samples: [u8; AUDIO_RING_DATA_BYTES],
}

const _: () = assert!(offset_of!(AsutraAudioRing, samples) == AUDIO_RING_HEADER_BYTES);
const _: () = assert!(size_of::<AsutraAudioRing>() == AUDIO_RING_MAX_BYTES);

impl AsutraAudioRing {
    /// Initializes the 64 KiB shared audio ring in place for 48 kHz `PCM_S16LE` stereo output.
    pub fn init_in_place(&mut self) {
        self.magic = AUDIO_RING_MAGIC;
        self.version = AUDIO_RING_VERSION;
        self.channels = AUDIO_CHANNELS_STEREO;
        self.sample_rate = AUDIO_SAMPLE_RATE_HZ;
        self.format = AUDIO_FORMAT_PCM_S16LE;
        self.flags = 0;
        self.data_bytes = AUDIO_RING_DATA_BYTES as u32;
        self._pad0 = 0;
        self.write_pos.store(0, Ordering::Release);
        self.read_pos.store(0, Ordering::Release);
        self.submitted_frames.store(0, Ordering::Release);
        self.consumed_frames.store(0, Ordering::Release);
        self._hdr_pad = [0; 16];
    }

    /// Securely clears all queued PCM sample frames and resets SPSC cursors upon
    /// sandbox exit, driver unload, or AI-Shield quarantine to prevent cross-domain audio leaks.
    pub fn zeroize_samples(&mut self) {
        self.write_pos.store(0, Ordering::Release);
        self.read_pos.store(0, Ordering::Release);
        unsafe {
            let mut ptr = self.samples.as_mut_ptr();
            let end = ptr.add(AUDIO_RING_DATA_BYTES);
            while ptr < end {
                core::ptr::write_volatile(ptr, 0);
                ptr = ptr.add(1);
            }
        }
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    #[inline(always)]
    pub fn is_valid_header(&self) -> bool {
        self.magic == AUDIO_RING_MAGIC
            && self.version == AUDIO_RING_VERSION
            && self.sample_rate == AUDIO_SAMPLE_RATE_HZ
            && self.format == AUDIO_FORMAT_PCM_S16LE
            && (self.data_bytes as usize) == AUDIO_RING_DATA_BYTES
    }

    #[inline]
    pub fn available_read_bytes(&self) -> usize {
        let cap = AUDIO_RING_DATA_BYTES;
        let w = (self.write_pos.load(Ordering::Acquire) as usize) % cap;
        let r = (self.read_pos.load(Ordering::Acquire) as usize) % cap;
        if w >= r {
            w - r
        } else {
            cap - (r - w)
        }
    }

    #[inline]
    pub fn available_write_bytes(&self) -> usize {
        let cap = AUDIO_RING_DATA_BYTES;
        cap.saturating_sub(self.available_read_bytes() + AUDIO_FRAME_BYTES)
    }

    /// Producer pushes complete `PCM_S16LE` frames (`bytes.len()` truncated to 4-byte frame boundary).
    /// Returns number of audio frames pushed (`> 0` on progress, `0` if full/empty input).
    pub fn try_push_frames(&mut self, pcm_bytes: &[u8]) -> usize {
        if !self.is_valid_header() {
            return 0;
        }
        let cap = AUDIO_RING_DATA_BYTES;
        let usable = pcm_bytes.len() - (pcm_bytes.len() % AUDIO_FRAME_BYTES);
        if usable == 0 {
            return 0;
        }
        let avail = self.available_write_bytes();
        let to_copy = usable.min(avail) - (usable.min(avail) % AUDIO_FRAME_BYTES);
        if to_copy == 0 {
            return 0;
        }
        let mut w = (self.write_pos.load(Ordering::Relaxed) as usize) % cap;
        let first = to_copy.min(cap - w);
        self.samples[w..w + first].copy_from_slice(&pcm_bytes[..first]);
        let rem = to_copy - first;
        if rem > 0 {
            self.samples[..rem].copy_from_slice(&pcm_bytes[first..first + rem]);
        }
        w = (w + to_copy) % cap;
        let frames = to_copy / AUDIO_FRAME_BYTES;
        self.write_pos.store(w as u32, Ordering::Release);
        self.submitted_frames
            .fetch_add(frames as u64, Ordering::Release);
        frames
    }

    /// Consumer (`audio.adm`) drains up to `out.len()` bytes (aligned to 4-byte frames).
    /// Returns bytes copied (`<= out.len()`).
    pub fn try_pop_frames(&mut self, out: &mut [u8]) -> usize {
        if !self.is_valid_header() || out.len() < AUDIO_FRAME_BYTES {
            return 0;
        }
        let cap = AUDIO_RING_DATA_BYTES;
        let avail = self.available_read_bytes();
        let max_req = out.len() - (out.len() % AUDIO_FRAME_BYTES);
        let to_copy = avail.min(max_req) - (avail.min(max_req) % AUDIO_FRAME_BYTES);
        if to_copy == 0 {
            return 0;
        }
        let mut r = (self.read_pos.load(Ordering::Relaxed) as usize) % cap;
        let first = to_copy.min(cap - r);
        out[..first].copy_from_slice(&self.samples[r..r + first]);
        let rem = to_copy - first;
        if rem > 0 {
            out[first..first + rem].copy_from_slice(&self.samples[..rem]);
        }
        r = (r + to_copy) % cap;
        let frames = to_copy / AUDIO_FRAME_BYTES;
        self.read_pos.store(r as u32, Ordering::Release);
        self.consumed_frames
            .fetch_add(frames as u64, Ordering::Release);
        to_copy
    }
}
