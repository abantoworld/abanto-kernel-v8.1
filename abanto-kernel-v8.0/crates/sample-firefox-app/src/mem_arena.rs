//! User-Space Dynamic Page Allocator (`firefox.aep` — `#![no_std]`, Zero-Heap, Zero `.unwrap()`)
//!
//! Wraps the kernel's `sys_mmap` / `sys_munmap` syscalls via `abanto_abi::syscall` to map
//! and unmap dynamic Ring-3 memory pages for:
//! - Large HTML/DOM buffers (`ArenaKind::HtmlDom`)
//! - Image decode buffers (`ArenaKind::ImageDecode`)
//! - Persistent cookie storage (`ArenaKind::CookieStore`)

use abanto_abi::syscall::{sys_mmap, sys_munmap};

pub const PAGE_SIZE: usize = 4096;
pub const MAX_REGION_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_MAPPED_ARENAS: usize = 8;

pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_ANONYMOUS: u64 = 0x20;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum ArenaKind {
    Empty = 0,
    HtmlDom = 1,
    ImageDecode = 2,
    CookieStore = 3,
    General = 4,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum MmapError {
    InvalidSize,
    TableFull,
    InvalidSlot,
    OutOfBounds,
    SyscallFailed(isize),
}

#[derive(Copy, Clone)]
pub struct MappedRegion {
    pub base_va: u64,
    pub len: usize,
    pub kind: ArenaKind,
    pub active: bool,
}

impl MappedRegion {
    pub const EMPTY: Self = Self {
        base_va: 0,
        len: 0,
        kind: ArenaKind::Empty,
        active: false,
    };

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active && self.base_va != 0 && self.len > 0
    }

    pub fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<usize, MmapError> {
        if !self.is_active() {
            return Err(MmapError::InvalidSlot);
        }
        let end = offset.checked_add(src.len()).ok_or(MmapError::OutOfBounds)?;
        if end > self.len {
            return Err(MmapError::OutOfBounds);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let dst_ptr = (self.base_va as usize)
            .checked_add(offset)
            .ok_or(MmapError::OutOfBounds)? as *mut u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, src.len());
        }
        Ok(src.len())
    }

    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<usize, MmapError> {
        if !self.is_active() {
            return Err(MmapError::InvalidSlot);
        }
        let end = offset.checked_add(dst.len()).ok_or(MmapError::OutOfBounds)?;
        if end > self.len {
            return Err(MmapError::OutOfBounds);
        }
        if dst.is_empty() {
            return Ok(0);
        }
        let src_ptr = (self.base_va as usize)
            .checked_add(offset)
            .ok_or(MmapError::OutOfBounds)? as *const u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), dst.len());
        }
        Ok(dst.len())
    }

    pub fn zero_wipe(&mut self) {
        if !self.is_active() {
            return;
        }
        unsafe {
            core::ptr::write_bytes(self.base_va as *mut u8, 0, self.len);
        }
    }
}

#[inline]
pub const fn align_up_page(size: usize) -> Option<usize> {
    if size == 0 {
        return None;
    }
    match size.checked_add(PAGE_SIZE - 1) {
        Some(v) => Some(v & !(PAGE_SIZE - 1)),
        None => None,
    }
}

pub struct UserPageAllocator {
    pub regions: [MappedRegion; MAX_MAPPED_ARENAS],
}

impl UserPageAllocator {
    pub const fn new() -> Self {
        Self {
            regions: [MappedRegion::EMPTY; MAX_MAPPED_ARENAS],
        }
    }

    pub fn alloc_pages(&mut self, kind: ArenaKind, requested_bytes: usize) -> Result<usize, MmapError> {
        let aligned = align_up_page(requested_bytes).ok_or(MmapError::InvalidSize)?;
        if aligned > MAX_REGION_BYTES {
            return Err(MmapError::InvalidSize);
        }

        let mut slot_opt = None;
        let mut i = 0usize;
        while i < MAX_MAPPED_ARENAS {
            if !self.regions[i].active {
                slot_opt = Some(i);
                break;
            }
            i += 1;
        }
        let slot = slot_opt.ok_or(MmapError::TableFull)?;

        let ret = sys_mmap(0, aligned as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        if ret <= 0 {
            return Err(MmapError::SyscallFailed(ret));
        }

        self.regions[slot] = MappedRegion {
            base_va: ret as u64,
            len: aligned,
            kind,
            active: true,
        };
        Ok(slot)
    }

    #[inline]
    pub fn alloc_html_dom(&mut self, requested_bytes: usize) -> Result<usize, MmapError> {
        self.alloc_pages(ArenaKind::HtmlDom, requested_bytes)
    }

    #[inline]
    pub fn alloc_image_decode(&mut self, requested_bytes: usize) -> Result<usize, MmapError> {
        self.alloc_pages(ArenaKind::ImageDecode, requested_bytes)
    }

    #[inline]
    pub fn alloc_cookie_store(&mut self, requested_bytes: usize) -> Result<usize, MmapError> {
        self.alloc_pages(ArenaKind::CookieStore, requested_bytes)
    }

    pub fn write_region(&mut self, slot: usize, offset: usize, src: &[u8]) -> Result<usize, MmapError> {
        if slot >= MAX_MAPPED_ARENAS {
            return Err(MmapError::InvalidSlot);
        }
        self.regions[slot].write_bytes(offset, src)
    }

    pub fn read_region(&self, slot: usize, offset: usize, dst: &mut [u8]) -> Result<usize, MmapError> {
        if slot >= MAX_MAPPED_ARENAS {
            return Err(MmapError::InvalidSlot);
        }
        self.regions[slot].read_bytes(offset, dst)
    }

    pub fn free_region(&mut self, slot: usize) -> Result<(), MmapError> {
        if slot >= MAX_MAPPED_ARENAS || !self.regions[slot].is_active() {
            return Err(MmapError::InvalidSlot);
        }
        let region_va = self.regions[slot].base_va;
        let region_len = self.regions[slot].len;
        if matches!(
            self.regions[slot].kind,
            ArenaKind::CookieStore | ArenaKind::HtmlDom
        ) {
            self.regions[slot].zero_wipe();
        }
        let ret = sys_munmap(region_va, region_len as u64);
        self.regions[slot] = MappedRegion::EMPTY;
        if ret < 0 {
            return Err(MmapError::SyscallFailed(ret));
        }
        Ok(())
    }

    pub fn release_all(&mut self) {
        let mut i = 0usize;
        while i < MAX_MAPPED_ARENAS {
            if self.regions[i].is_active() {
                let _ = self.free_region(i);
            }
            i += 1;
        }
    }

    pub fn active_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < MAX_MAPPED_ARENAS {
            if self.regions[i].is_active() {
                count = count.saturating_add(1);
            }
            i += 1;
        }
        count
    }

    pub fn total_mapped_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut i = 0usize;
        while i < MAX_MAPPED_ARENAS {
            if self.regions[i].is_active() {
                total = total.saturating_add(self.regions[i].len);
            }
            i += 1;
        }
        total
    }
}
