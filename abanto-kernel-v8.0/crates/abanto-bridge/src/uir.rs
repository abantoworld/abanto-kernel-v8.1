//! Zero-copy `Abanto-UIR` 64-bit register bytecode parser (`#![no_std]`).

use abanto_abi::bridge::{
    UirHeader, UirInsn, ABANTO_UIR_VERSION, MAGIC_AUIR, UIR_MAX_INSNS, UIR_MAX_MEM_BYTES,
};
use abanto_abi::module_format::fnv1a_64;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UirParseError {
    TooSmall,
    BadMagic,
    BadVersion,
    EmptyProgram,
    TooManyInstructions,
    MemLimitExceeded,
    EntryOutOfBounds,
    TruncatedBody,
    ChecksumMismatch,
}

/// Borrowed, FNV-verified view over an `Abanto-UIR` binary payload.
#[derive(Copy, Clone)]
pub struct UirModule<'a> {
    pub header: UirHeader,
    pub insn_bytes: &'a [u8],
    pub data_bytes: &'a [u8],
}

impl<'a> UirModule<'a> {
    #[inline]
    pub fn insn_count(&self) -> usize {
        self.header.insn_count as usize
    }

    #[inline]
    pub fn insn_at(&self, index: usize) -> Option<UirInsn> {
        let start = index.checked_mul(UirInsn::SIZE)?;
        let end = start.checked_add(UirInsn::SIZE)?;
        UirInsn::from_le_bytes(self.insn_bytes.get(start..end)?)
    }
}

/// Parses and checksum-verifies an `Abanto-UIR` stream without heap allocation.
pub fn parse_uir<'a>(raw: &'a [u8]) -> Result<UirModule<'a>, UirParseError> {
    if raw.len() < UirHeader::SIZE {
        return Err(UirParseError::TooSmall);
    }
    let header = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const UirHeader) };
    if header.magic != MAGIC_AUIR {
        return Err(UirParseError::BadMagic);
    }
    let version = header.version;
    if version != ABANTO_UIR_VERSION {
        return Err(UirParseError::BadVersion);
    }
    let insn_count = header.insn_count as usize;
    if insn_count == 0 {
        return Err(UirParseError::EmptyProgram);
    }
    if insn_count > UIR_MAX_INSNS {
        return Err(UirParseError::TooManyInstructions);
    }
    let mem_bytes = header.mem_bytes;
    if mem_bytes > UIR_MAX_MEM_BYTES {
        return Err(UirParseError::MemLimitExceeded);
    }
    let entry_insn = header.entry_insn as usize;
    if entry_insn >= insn_count {
        return Err(UirParseError::EntryOutOfBounds);
    }

    let code_bytes = insn_count
        .checked_mul(UirInsn::SIZE)
        .ok_or(UirParseError::TruncatedBody)?;
    let data_bytes_len = header.data_size as usize;
    let body_len = code_bytes
        .checked_add(data_bytes_len)
        .ok_or(UirParseError::TruncatedBody)?;
    let total_end = UirHeader::SIZE
        .checked_add(body_len)
        .ok_or(UirParseError::TruncatedBody)?;
    if raw.len() < total_end {
        return Err(UirParseError::TruncatedBody);
    }
    if (data_bytes_len as u64) > mem_bytes {
        return Err(UirParseError::MemLimitExceeded);
    }

    let body = &raw[UirHeader::SIZE..total_end];
    let stored_sum = header.checksum;
    if fnv1a_64(body) != stored_sum {
        return Err(UirParseError::ChecksumMismatch);
    }

    Ok(UirModule {
        header,
        insn_bytes: &body[..code_bytes],
        data_bytes: &body[code_bytes..],
    })
}
