//! Zero-Heap Ring-3 Page Arena for `ajs.aep` (`#![no_std]`, zero `.unwrap()`)
//!
//! Uses `abanto_abi::syscall::{sys_mmap, sys_munmap}` (SYS_MMAP = 33, SYS_MUNMAP = 34)
//! to manage dynamic JS script buffers and object store pages.

use abanto_abi::syscall::{sys_mmap, sys_munmap};

pub const PAGE_SIZE: usize = 4096;
pub const MAX_ARENA_BYTES: usize = 4 * 1024 * 1024;
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_ANONYMOUS: u64 = 0x20;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum ArenaKind {
    Empty = 0,
    ScriptBuf = 1,
    ObjectStore = 2,
}

#[derive(Copy, Clone)]
pub struct MappedPage {
    pub kind: ArenaKind,
    pub base_va: u64,
    pub len: usize,
    pub used: usize,
}

impl MappedPage {
    pub const EMPTY: Self = Self {
        kind: ArenaKind::Empty,
        base_va: 0,
        len: 0,
        used: 0,
    };

    #[inline]
    pub fn is_active(&self) -> bool {
        self.kind != ArenaKind::Empty && self.base_va != 0 && self.len > 0
    }

    pub fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<usize, isize> {
        if !self.is_active() {
            return Err(-1);
        }
        let end = offset.saturating_add(src.len());
        if end > self.len {
            return Err(-2);
        }
        let dst = (self.base_va as *mut u8).wrapping_add(offset);
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        }
        if end > self.used {
            self.used = end;
        }
        Ok(src.len())
    }

    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<usize, isize> {
        if !self.is_active() {
            return Err(-1);
        }
        let end = offset.saturating_add(dst.len());
        if end > self.len {
            return Err(-2);
        }
        let src = (self.base_va as *const u8).wrapping_add(offset);
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len());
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
        self.used = 0;
    }
}

pub struct JsMemArena {
    pub script_page: MappedPage,
    pub object_page: MappedPage,
}

impl JsMemArena {
    pub const fn new() -> Self {
        Self {
            script_page: MappedPage::EMPTY,
            object_page: MappedPage::EMPTY,
        }
    }

    fn map_page(kind: ArenaKind, requested_bytes: usize) -> Result<MappedPage, isize> {
        if requested_bytes == 0 || requested_bytes > MAX_ARENA_BYTES {
            return Err(-3);
        }
        let aligned = (requested_bytes + (PAGE_SIZE - 1)) & !(PAGE_SIZE - 1);
        let ret = sys_mmap(0, aligned as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        if ret <= 0 {
            return Err(ret);
        }
        Ok(MappedPage {
            kind,
            base_va: ret as u64,
            len: aligned,
            used: 0,
        })
    }

    pub fn init(&mut self, script_bytes: usize, object_bytes: usize) -> Result<(), isize> {
        if !self.script_page.is_active() {
            self.script_page = Self::map_page(ArenaKind::ScriptBuf, script_bytes)?;
        }
        if !self.object_page.is_active() {
            self.object_page = Self::map_page(ArenaKind::ObjectStore, object_bytes)?;
        }
        Ok(())
    }

    pub fn store_script(&mut self, src: &[u8]) -> Result<usize, isize> {
        if !self.script_page.is_active() {
            return Err(-1);
        }
        self.script_page.zero_wipe();
        self.script_page.write_bytes(0, src)
    }

    pub fn release_all(&mut self) {
        if self.script_page.is_active() {
            self.script_page.zero_wipe();
            let _ = sys_munmap(self.script_page.base_va, self.script_page.len as u64);
            self.script_page = MappedPage::EMPTY;
        }
        if self.object_page.is_active() {
            self.object_page.zero_wipe();
            let _ = sys_munmap(self.object_page.base_va, self.object_page.len as u64);
            self.object_page = MappedPage::EMPTY;
        }
    }
}
