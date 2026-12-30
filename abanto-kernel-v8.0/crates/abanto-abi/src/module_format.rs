//! ABANTO Custom Binary Format (`AKB8`, `AOS8`, `AUI8`) — 32-Byte Header Contract
//!
//! Replaces generic ELF headers on disk with a compact, strictly verified 32-byte
//! native format so foreign OS/executable binaries can never be loaded by mistake
//! and every payload is checksum-verified before mapping into Ring-0 or Ring-3 memory.

use core::mem::size_of;

pub const ABANTO_BIN_VERSION: u16 = 0x0800;

pub const MAGIC_AKB8: [u8; 4] = [0x41, 0x4B, 0x42, 0x38]; // b"AKB8" -> abanto-kernel.akb
pub const MAGIC_AOS8: [u8; 4] = [0x41, 0x4F, 0x53, 0x38]; // b"AOS8" -> abanto-os.aos
pub const MAGIC_AUI8: [u8; 4] = [0x41, 0x55, 0x49, 0x38]; // b"AUI8" -> asutra-gui.aui
pub const MAGIC_FATK: [u8; 4] = [0x46, 0x41, 0x54, 0x4B]; // b"FATK" -> polyglot dual-arch kernel container
pub const MAGIC_FATM: [u8; 4] = [0x46, 0x41, 0x54, 0x4D]; // b"FATM" -> polyglot dual-arch module container (.aos/.aui/.adm/.aep)
pub const ABANTO_FAT_VERSION: u32 = 1;

pub const MODULE_TYPE_KERNEL: u16 = 1;
pub const MODULE_TYPE_OS: u16 = 2;
pub const MODULE_TYPE_GUI: u16 = 3;

/// Canonical virtual load bases matching `kernel.ld`, `user-os.ld`, and `user-gui.ld`.
pub const ABANTO_KERNEL_BASE_VA: u64 = 0xFFFF_FFFF_8000_0000;
pub const ABANTO_OS_BASE_VA: u64 = 0x0000_0000_0040_0000;
pub const ASUTRA_GUI_BASE_VA: u64 = 0x0000_0000_0080_0000;

pub const FNV1A_64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
pub const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01B3;

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AbantoModuleHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub module_type: u16,
    pub entry_offset: u64,
    pub payload_size: u64,
    pub checksum: u64,
}

const _: () = assert!(size_of::<AbantoModuleHeader>() == 32);

#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    let mut i = 0usize;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
        i += 1;
    }
    hash
}

impl AbantoModuleHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub fn parse(raw: &[u8]) -> Result<(Self, &[u8]), &'static str> {
        if raw.len() < Self::SIZE {
            return Err("Binary smaller than 32-byte AbantoModuleHeader");
        }
        let hdr = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) };

        let expected_type = match hdr.magic {
            MAGIC_AKB8 => MODULE_TYPE_KERNEL,
            MAGIC_AOS8 => MODULE_TYPE_OS,
            MAGIC_AUI8 => MODULE_TYPE_GUI,
            _ => return Err("Invalid ABANTO binary magic (expected AKB8/AOS8/AUI8)"),
        };

        let ver = hdr.version;
        if ver != ABANTO_BIN_VERSION {
            return Err("Unsupported ABANTO binary version (expected 0x0800)");
        }

        let mtype = hdr.module_type;
        if mtype != expected_type {
            return Err("Header module_type mismatch against magic signature");
        }

        let payload_len = hdr.payload_size as usize;
        if payload_len == 0 {
            return Err("Empty ABANTO binary payload");
        }
        let total_needed = Self::SIZE.checked_add(payload_len).ok_or("Payload size overflow")?;
        if raw.len() < total_needed {
            return Err("Truncated ABANTO binary payload");
        }

        let entry_off = hdr.entry_offset;
        if entry_off >= hdr.payload_size {
            return Err("Entry offset out of payload bounds");
        }

        let payload = &raw[Self::SIZE..total_needed];
        let expected_sum = hdr.checksum;
        let actual_sum = fnv1a_64(payload);
        if actual_sum != expected_sum {
            return Err("FNV-1a 64-bit checksum mismatch (corrupted or tampered binary)");
        }

        Ok((hdr, payload))
    }

    #[inline]
    pub const fn canonical_base_va(&self) -> Option<u64> {
        match self.module_type {
            MODULE_TYPE_KERNEL => Some(ABANTO_KERNEL_BASE_VA),
            MODULE_TYPE_OS => Some(ABANTO_OS_BASE_VA),
            MODULE_TYPE_GUI => Some(ASUTRA_GUI_BASE_VA),
            _ => None,
        }
    }
}

/// 64-byte polyglot container header allowing one single `abanto-kernel.akb` file
/// to carry both `x86_64` and `aarch64` kernel payloads with per-arch FNV-1a checksums.
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AbantoFatHeader {
    pub magic: [u8; 4], // b"FATK"
    pub version: u32,   // 1
    pub x86_64_offset: u64,
    pub x86_64_size: u64,
    pub x86_64_checksum: u64,
    pub aarch64_offset: u64,
    pub aarch64_size: u64,
    pub aarch64_checksum: u64,
    pub reserved: [u8; 8],
}

const _: () = assert!(size_of::<AbantoFatHeader>() == 64);

fn resolve_fat_slice_with_magic<'a>(
    file_bytes: &'a [u8],
    expected_magic: [u8; 4],
    label: &'static str,
) -> Result<&'a [u8], &'static str> {
    if file_bytes.len() < 4 || file_bytes[0..4] != expected_magic {
        return Ok(file_bytes);
    }
    if file_bytes.len() < AbantoFatHeader::SIZE {
        return Err(label);
    }
    let hdr = unsafe { core::ptr::read_unaligned(file_bytes.as_ptr() as *const AbantoFatHeader) };
    let ver = hdr.version;
    if ver != ABANTO_FAT_VERSION {
        return Err("Unsupported polyglot FAT header version (expected 1)");
    }

    #[cfg(target_arch = "x86_64")]
    let (off_u64, size_u64, expected_sum) = {
        let o = hdr.x86_64_offset;
        let s = hdr.x86_64_size;
        let c = hdr.x86_64_checksum;
        (o, s, c)
    };
    #[cfg(target_arch = "aarch64")]
    let (off_u64, size_u64, expected_sum) = {
        let o = hdr.aarch64_offset;
        let s = hdr.aarch64_size;
        let c = hdr.aarch64_checksum;
        (o, s, c)
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = hdr;
        return Err("Unsupported target architecture for polyglot binary");
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        if size_u64 == 0 {
            return Err("Polyglot slice for current architecture is empty");
        }
        if off_u64 < AbantoFatHeader::SIZE as u64 {
            return Err("Polyglot slice overlaps 64-byte header");
        }
        let off = usize::try_from(off_u64).map_err(|_| "Polyglot slice offset overflows usize")?;
        let len = usize::try_from(size_u64).map_err(|_| "Polyglot slice size overflows usize")?;
        let end = off.checked_add(len).ok_or("Polyglot slice range overflow")?;
        if end > file_bytes.len() {
            return Err("Polyglot slice extends past end of file");
        }
        let slice = &file_bytes[off..end];
        if fnv1a_64(slice) != expected_sum {
            return Err("Polyglot slice FNV-1a 64-bit checksum mismatch");
        }
        Ok(slice)
    }
}

impl AbantoFatHeader {
    pub const SIZE: usize = size_of::<Self>();

    /// Extracts and FNV-1a verifies the host-architecture kernel slice from a `FATK`
    /// polyglot binary, or returns `file_bytes` unchanged if the magic is not `b"FATK"`.
    pub fn resolve_slice<'a>(file_bytes: &'a [u8]) -> Result<&'a [u8], &'static str> {
        resolve_fat_slice_with_magic(
            file_bytes,
            MAGIC_FATK,
            "FATK binary smaller than 64-byte AbantoFatHeader",
        )
    }
}

/// Universal 64-byte polyglot module header allowing one single `.aos`, `.aui`, `.adm`, or `.aep`
/// file to carry both `x86_64` and `aarch64` payloads with per-arch FNV-1a checksums.
/// Single-arch files without `b"FATM"` magic are returned unchanged for 100% backward compatibility.
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AbantoFatModuleHeader {
    pub magic: [u8; 4], // b"FATM"
    pub version: u32,   // 1
    pub x86_64_offset: u64,
    pub x86_64_size: u64,
    pub x86_64_checksum: u64,
    pub aarch64_offset: u64,
    pub aarch64_size: u64,
    pub aarch64_checksum: u64,
    pub reserved: [u8; 8],
}

const _: () = assert!(size_of::<AbantoFatModuleHeader>() == 64);

impl AbantoFatModuleHeader {
    pub const SIZE: usize = size_of::<Self>();

    /// Returns `true` if `file_bytes` starts with the `b"FATM"` polyglot module magic.
    #[inline]
    pub fn is_fat_module(file_bytes: &[u8]) -> bool {
        file_bytes.len() >= 4 && file_bytes[0..4] == MAGIC_FATM
    }

    /// Extracts and FNV-1a verifies the host-architecture module slice from a `FATM`
    /// polyglot binary, or returns `file_bytes` unchanged if the magic is not `b"FATM"`.
    pub fn resolve_slice<'a>(file_bytes: &'a [u8]) -> Result<&'a [u8], &'static str> {
        resolve_fat_slice_with_magic(
            file_bytes,
            MAGIC_FATM,
            "FATM binary smaller than 64-byte AbantoFatModuleHeader",
        )
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_header_size_is_32_and_tamper_detected() {
        assert_eq!(core::mem::size_of::<AbantoModuleHeader>(), 32);
        assert_eq!(core::mem::size_of::<AbantoFatHeader>(), 64);
        assert_eq!(core::mem::size_of::<AbantoFatModuleHeader>(), 64);
        let payload = [0x90u8, 0xC3, 0x01, 0x02];
        let sum = fnv1a_64(&payload);
        let mut altered = payload;
        let idx: usize = kani::any();
        kani::assume(idx < 4);
        let delta: u8 = kani::any();
        kani::assume(delta != 0);
        altered[idx] ^= delta;
        assert!(fnv1a_64(&altered) != sum);
    }
}
