//! In-Memory Zero-Heap `AEP8` v2 Verifier & PQC Decryptor (`crates/abanto-os/src/aep_loader.rs`)
//!
//! Enforces strict non-extractable `.aep` execution inside `abanto-os.aos`:
//! - When `AEP8_FLAG_PQC_ENCRYPTED` is set in the 32-byte `AepAppHeader`, verifies the
//!   `SLH-DSA` / `SHA3-256` authentication tag and `Poly1305` AEAD tag FIRST, then
//!   decrypts the flat payload **in-place** inside isolated Ring-3 domain pages
//!   (`AEP_DOMAIN_PAGES`, static `.bss`, zero-heap).
//! - Decrypted bytes are NEVER written back to VFS or disk, and are volatile-zeroized
//!   immediately after execution handoff via `wipe_domain_pages()`.
//! - Legacy unencrypted `AEP8` v1 packages remain supported via FNV-1a verification.

use crate::afs_v30::{FsClient, MAX_VFS_IO_BYTES};
use abanto_abi::module_format::{fnv1a_64, AbantoFatModuleHeader};
use abanto_abi::module_lifecycle::{
    AbantoLargeImageDescriptor, AbantoUri, AbantoWxTrailer, AepAppHeader, ABANTO_ARCH_AARCH64,
    ABANTO_ARCH_LEGACY_X64, ABANTO_ARCH_X86_64, ABANTO_LARGE_TRAILER_MAGIC,
    ABANTO_WX_TRAILER_MAGIC, AEP_MAGIC, AEP_VERSION,
};
use abanto_sdk::pqc_aep::{
    decrypt_aep_pqc_in_place, is_aep_pqc_encrypted, verify_aep_pqc_seal, zeroize_bytes,
    AepPqcError, AEP8_FLAG_PQC_ENCRYPTED, AEP_PQC_ENVELOPE_SIZE,
};

#[inline(always)]
const fn host_arch_id() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        ABANTO_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        ABANTO_ARCH_AARCH64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        ABANTO_ARCH_LEGACY_X64
    }
}

/// Maximum supported `.aep` binary image span (`4 MiB + 64 KiB` for `PQC8` envelope + header)
/// so large sandboxed apps (`abanto-browser.aep`, `youtube.aep`) stream & verify zero-heap.
pub const AEP_MAX_IMAGE_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;

/// 64 KiB chunk size matching `ADM_VFS_DATA_MAX` (`read_file_chunked` VFS window).
pub const AEP_STREAM_CHUNK_BYTES: usize = MAX_VFS_IO_BYTES;

/// Static `.bss` 64 KiB chunk buffer used by `stream_aep_from_vfs` (zero stack bloat).
static mut AEP_STREAM_CHUNK: [u8; AEP_STREAM_CHUNK_BYTES] = [0; AEP_STREAM_CHUNK_BYTES];

/// Static `.bss` 4 MiB+ receive buffer holding chunked VFS reads of large `.aep` binaries.
static mut AEP_RAW_STREAM_STAGE: [u8; 32 + AEP_MAX_IMAGE_BYTES + 32] =
    [0; 32 + AEP_MAX_IMAGE_BYTES + 32];

/// Isolated zero-heap static `.bss` staging buffer holding both the in-place decrypted
/// domain payload (`out[32..]`) and its kernel-compatible `AEP8` v1 header + optional
/// `ABWX` W^X segmentation trailer for `sys_module_install` / `sys_module_update` /
/// `sys_package_run`.
static mut AEP_EXEC_IMAGE: [u8; 32 + AEP_MAX_IMAGE_BYTES + 32] = [0; 32 + AEP_MAX_IMAGE_BYTES + 32];

/// Metadata produced by successful `.aep` validation / in-place decryption.
/// Includes full `u64` fields so multi-gigabyte to multi-terabyte demand-paged binaries
/// are represented without 32-bit truncation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LoadedAepInfo {
    pub app_id: u16,
    pub app_rev: u16,
    pub window_flags: u16,
    pub entry_offset: u32,
    pub exit_offset: u32,
    pub plaintext_len: usize,
    pub bss_len: usize,
    pub entry_offset_u64: u64,
    pub exit_offset_u64: u64,
    pub plaintext_len_u64: u64,
    pub bss_len_u64: u64,
    pub text_pages: u32,
    pub rodata_pages: u32,
    pub target_arch: u16,
    pub pqc_encrypted: bool,
}

impl LoadedAepInfo {
    #[inline]
    pub const fn total_mem_len(&self) -> usize {
        self.plaintext_len.saturating_add(self.bss_len)
    }

    #[inline]
    pub const fn total_mem_len_u64(&self) -> u64 {
        self.plaintext_len_u64.saturating_add(self.bss_len_u64)
    }
}

/// Result of inspecting or streaming an `.aep` package from VFS.
pub enum AepStreamResult {
    /// Image fits within the static in-RAM staging window and is ready for immediate execution.
    InMemory(&'static [u8]),
    /// Image exceeds the static staging window and must be mapped via `u64` VMA demand paging.
    DemandPagedVma(LoadedAepInfo),
}

/// Errors emitted when rejecting malformed or tampered `.aep` binaries.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AepLoadError {
    InvalidHeader,
    TamperDetected(AepPqcError),
    DomainBufferTooSmall,
    UnsupportedArch(u16),
}

impl AepLoadError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidHeader => "Invalid AEP8 header or FNV-1a checksum mismatch",
            Self::TamperDetected(AepPqcError::AuthTagMismatch) => {
                "SLH-DSA/SHA3-256 auth tag mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(AepPqcError::Poly1305Mismatch) => {
                "Poly1305 AEAD tag mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(AepPqcError::ChecksumMismatch) => {
                "AEP8 FNV-1a checksum mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(AepPqcError::NonceMismatch) => {
                "PQC nonce binding mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(_) => "PQC AEP8 envelope validation failed",
            Self::DomainBufferTooSmall => {
                "AEP8 payload exceeds static staging window (use probe_aep_header_u64 for demand-paged VMA)"
            }
            Self::UnsupportedArch(_) => "AEP8 app target_arch does not match host CPU architecture",
        }
    }
}

#[inline]
fn decode_wx_from_env_flags(flags: u32) -> (u32, u32) {
    let text_pages = (flags >> 8) & 0xFFF;
    let rodata_pages = (flags >> 20) & 0xFFF;
    (text_pages, rodata_pages)
}

/// Probes an arbitrarily large (`u64` scale: 2 MiB -> 2 GiB -> 100 GiB -> 1,000 GiB+) `.aep`
/// binary directly from VFS by reading only its initial 64 KiB header chunk (plus optional
/// trailing 64-byte `AB64` descriptor), requiring zero full-file RAM copy.
pub fn probe_aep_header_u64(
    volume: &mut FsClient,
    uri: &[u8],
) -> Result<LoadedAepInfo, AepLoadError> {
    if AbantoUri::parse(uri).is_err() {
        return Err(AepLoadError::InvalidHeader);
    }
    let chunk = unsafe { &mut *core::ptr::addr_of_mut!(AEP_STREAM_CHUNK) };
    let Ok((read, total_size)) = volume.read_file_chunked(uri, 0, chunk) else {
        zeroize_bytes(chunk);
        return Err(AepLoadError::InvalidHeader);
    };
    if read < AepAppHeader::SIZE || total_size < (AepAppHeader::SIZE as u64) || &chunk[0..4] != &AEP_MAGIC {
        zeroize_bytes(chunk);
        return Err(AepLoadError::InvalidHeader);
    }
    let app_id = u16::from_le_bytes([chunk[6], chunk[7]]);
    let app_rev = u16::from_le_bytes([chunk[8], chunk[9]]);
    let window_flags = u16::from_le_bytes([chunk[10], chunk[11]]);
    let entry_offset = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
    let exit_offset = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
    let payload_len_u32 = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]);
    let pqc_encrypted = (window_flags & AEP8_FLAG_PQC_ENCRYPTED) != 0;
    zeroize_bytes(chunk);

    // Optional trailing 64-byte `AB64` descriptor for true `u64` multi-GB/TB image geometry.
    let mut ab64_opt: Option<AbantoLargeImageDescriptor> = None;
    if total_size >= (AepAppHeader::SIZE as u64) + (AbantoLargeImageDescriptor::SIZE as u64) {
        let tail_off = total_size - (AbantoLargeImageDescriptor::SIZE as u64);
        if let Ok((tread, _)) = volume.read_file_chunked(uri, tail_off, chunk) {
            if tread >= AbantoLargeImageDescriptor::SIZE {
                ab64_opt = AbantoLargeImageDescriptor::parse_from_slice(
                    &chunk[..AbantoLargeImageDescriptor::SIZE],
                );
            }
        }
        zeroize_bytes(chunk);
    }

    if let Some(d) = ab64_opt {
        let text_pages = ((d.text_bytes.saturating_add(4095) / 4096).min(u32::MAX as u64)) as u32;
        let rodata_pages = ((d.rodata_bytes.saturating_add(4095) / 4096).min(u32::MAX as u64)) as u32;
        return Ok(LoadedAepInfo {
            app_id,
            app_rev,
            window_flags,
            entry_offset: d.entry_offset.min(u32::MAX as u64) as u32,
            exit_offset: d.exit_offset.min(u32::MAX as u64) as u32,
            plaintext_len: d.payload_bytes.min(usize::MAX as u64) as usize,
            bss_len: d.bss_bytes.min(usize::MAX as u64) as usize,
            entry_offset_u64: d.entry_offset,
            exit_offset_u64: d.exit_offset,
            plaintext_len_u64: d.payload_bytes,
            bss_len_u64: d.bss_bytes,
            text_pages,
            rodata_pages,
            target_arch: ABANTO_ARCH_LEGACY_X64,
            pqc_encrypted,
        });
    }

    let payload_len_u64 = if payload_len_u32 == 0 {
        total_size.saturating_sub(AepAppHeader::SIZE as u64)
    } else {
        payload_len_u32 as u64
    };
    Ok(LoadedAepInfo {
        app_id,
        app_rev,
        window_flags,
        entry_offset,
        exit_offset,
        plaintext_len: payload_len_u64.min(usize::MAX as u64) as usize,
        bss_len: 0,
        entry_offset_u64: entry_offset as u64,
        exit_offset_u64: exit_offset as u64,
        plaintext_len_u64: payload_len_u64,
        bss_len_u64: 0,
        text_pages: 0,
        rodata_pages: 0,
        target_arch: ABANTO_ARCH_LEGACY_X64,
        pqc_encrypted,
    })
}

/// Streams an `.aep` binary from VFS in 64 KiB chunks via `FsClient::read_file_chunked` into
/// static `.bss` (`AEP_RAW_STREAM_STAGE`) with zero stack bloat and zero heap allocation.
/// Uses full `u64` offset/size validation; oversized binaries should use `probe_aep_header_u64`
/// for lazy demand-paged VMA execution.
pub fn stream_aep_from_vfs(
    volume: &mut FsClient,
    uri: &[u8],
) -> Result<&'static [u8], AepLoadError> {
    if AbantoUri::parse(uri).is_err() {
        return Err(AepLoadError::InvalidHeader);
    }
    let stage = unsafe { &mut *core::ptr::addr_of_mut!(AEP_RAW_STREAM_STAGE) };
    let chunk = unsafe { &mut *core::ptr::addr_of_mut!(AEP_STREAM_CHUNK) };
    let mut offset_u64 = 0u64;
    let mut expected_total = 0u64;

    loop {
        let Ok((read, total_size)) = volume.read_file_chunked(uri, offset_u64, chunk) else {
            zeroize_bytes(chunk);
            let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
            zeroize_bytes(&mut stage[..zero_len]);
            return Err(AepLoadError::InvalidHeader);
        };
        if total_size == 0 || total_size > (stage.len() as u64) {
            zeroize_bytes(chunk);
            let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
            zeroize_bytes(&mut stage[..zero_len]);
            return Err(if total_size == 0 {
                AepLoadError::InvalidHeader
            } else {
                AepLoadError::DomainBufferTooSmall
            });
        }
        expected_total = total_size;
        if read == 0 {
            break;
        }
        let Some(next_off_u64) = offset_u64.checked_add(read as u64) else {
            zeroize_bytes(chunk);
            let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
            zeroize_bytes(&mut stage[..zero_len]);
            return Err(AepLoadError::DomainBufferTooSmall);
        };
        if next_off_u64 > (stage.len() as u64) {
            zeroize_bytes(chunk);
            let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
            zeroize_bytes(&mut stage[..zero_len]);
            return Err(AepLoadError::DomainBufferTooSmall);
        }
        let off = offset_u64 as usize;
        let next_off = next_off_u64 as usize;
        stage[off..next_off].copy_from_slice(&chunk[..read]);
        offset_u64 = next_off_u64;
        if offset_u64 >= total_size {
            break;
        }
    }
    zeroize_bytes(chunk);

    if offset_u64 < 32 || offset_u64 < expected_total || &stage[0..4] != &AEP_MAGIC {
        let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
        zeroize_bytes(&mut stage[..zero_len]);
        return Err(AepLoadError::InvalidHeader);
    }
    let payload_len = u32::from_le_bytes([stage[20], stage[21], stage[22], stage[23]]) as u64;
    let Some(base_total) = 32u64.checked_add(payload_len) else {
        let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
        zeroize_bytes(&mut stage[..zero_len]);
        return Err(AepLoadError::InvalidHeader);
    };
    let base_idx = base_total as usize;
    let has_wx_trailer = base_total.checked_add(32) == Some(offset_u64)
        && stage.get(base_idx..base_idx + 4) == Some(&ABANTO_WX_TRAILER_MAGIC);
    let has_ab64_trailer = base_total.checked_add(AbantoLargeImageDescriptor::SIZE as u64)
        == Some(offset_u64)
        && stage.get(base_idx..base_idx + 4) == Some(&ABANTO_LARGE_TRAILER_MAGIC);
    if base_total != offset_u64 && !has_wx_trailer && !has_ab64_trailer {
        let zero_len = (offset_u64.min(stage.len() as u64)) as usize;
        zeroize_bytes(&mut stage[..zero_len]);
        return Err(AepLoadError::InvalidHeader);
    }
    Ok(&stage[..offset_u64 as usize])
}

/// Validates an `.aep` package buffer without decrypting to disk/VFS.
/// Used during `apm install` and `apm update` so only authentic, still-encrypted
/// `.aep` binaries are accepted into `abanto://apps/`.
pub fn validate_aep_package(raw: &[u8]) -> Result<LoadedAepInfo, AepLoadError> {
    let raw = AbantoFatModuleHeader::resolve_slice(raw)
        .map_err(|_| AepLoadError::InvalidHeader)?;
    if is_aep_pqc_encrypted(raw) {
        let (hdr, env) = verify_aep_pqc_seal(raw).map_err(AepLoadError::TamperDetected)?;
        let (text_pages, rodata_pages) = decode_wx_from_env_flags(env.envelope_flags);
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: env.plaintext_len as usize,
            bss_len: env.bss_len as usize,
            entry_offset_u64: hdr.entry_offset as u64,
            exit_offset_u64: hdr.exit_offset as u64,
            plaintext_len_u64: env.plaintext_len as u64,
            bss_len_u64: env.bss_len as u64,
            text_pages,
            rodata_pages,
            target_arch: ABANTO_ARCH_LEGACY_X64,
            pqc_encrypted: true,
        })
    } else {
        let (hdr, payload) =
            AepAppHeader::parse(raw).map_err(|_| AepLoadError::InvalidHeader)?;
        let wx = AbantoWxTrailer::parse_after_payload(raw, AepAppHeader::SIZE + payload.len());
        let target_arch = if let Some(w) = wx {
            if !w.is_compatible_with(host_arch_id()) {
                return Err(AepLoadError::UnsupportedArch(w.target_arch));
            }
            w.target_arch
        } else if host_arch_id() == ABANTO_ARCH_AARCH64 {
            return Err(AepLoadError::UnsupportedArch(ABANTO_ARCH_LEGACY_X64));
        } else {
            ABANTO_ARCH_LEGACY_X64
        };
        let (text_pages, rodata_pages) = wx
            .map(|w| (w.text_pages, w.rodata_pages))
            .unwrap_or((0, 0));
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: payload.len(),
            bss_len: 0,
            entry_offset_u64: hdr.entry_offset as u64,
            exit_offset_u64: hdr.exit_offset as u64,
            plaintext_len_u64: payload.len() as u64,
            bss_len_u64: 0,
            text_pages,
            rodata_pages,
            target_arch,
            pqc_encrypted: false,
        })
    }
}

/// Verifies integrity FIRST and then decrypts PQC-sealed `AEP8` v2 payloads **in-place**
/// inside the caller-provided isolated Ring-3 domain pages slice (zero-heap).
/// Refuses execution immediately if even 1 byte of the `.aep` binary has been tampered with.
pub fn load_and_decrypt_aep_into_domain(
    raw: &[u8],
    domain_pages: &mut [u8],
) -> Result<LoadedAepInfo, AepLoadError> {
    let raw = AbantoFatModuleHeader::resolve_slice(raw).map_err(|_| {
        zeroize_bytes(domain_pages);
        AepLoadError::InvalidHeader
    })?;
    if is_aep_pqc_encrypted(raw) {
        let (hdr, pt_len) =
            decrypt_aep_pqc_in_place(raw, domain_pages).map_err(|e| {
                // Ensure zero residual bytes remain on failure.
                zeroize_bytes(domain_pages);
                AepLoadError::TamperDetected(e)
            })?;
        let (text_pages, rodata_pages, bss_len) =
            if raw.len() >= AepAppHeader::SIZE + AEP_PQC_ENVELOPE_SIZE {
                let f = &raw[AepAppHeader::SIZE + 12..AepAppHeader::SIZE + 16];
                let flags = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
                let (tp, rp) = decode_wx_from_env_flags(flags);
                let b = &raw[AepAppHeader::SIZE + 812..AepAppHeader::SIZE + 816];
                let bss = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
                (tp, rp, bss)
            } else {
                (0, 0, 0)
            };
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: pt_len,
            bss_len,
            entry_offset_u64: hdr.entry_offset as u64,
            exit_offset_u64: hdr.exit_offset as u64,
            plaintext_len_u64: pt_len as u64,
            bss_len_u64: bss_len as u64,
            text_pages,
            rodata_pages,
            target_arch: ABANTO_ARCH_LEGACY_X64,
            pqc_encrypted: true,
        })
    } else {
        let (hdr, payload) =
            AepAppHeader::parse(raw).map_err(|_| AepLoadError::InvalidHeader)?;
        let wx = AbantoWxTrailer::parse_after_payload(raw, AepAppHeader::SIZE + payload.len());
        let target_arch = if let Some(w) = wx {
            if !w.is_compatible_with(host_arch_id()) {
                zeroize_bytes(domain_pages);
                return Err(AepLoadError::UnsupportedArch(w.target_arch));
            }
            w.target_arch
        } else if host_arch_id() == ABANTO_ARCH_AARCH64 {
            zeroize_bytes(domain_pages);
            return Err(AepLoadError::UnsupportedArch(ABANTO_ARCH_LEGACY_X64));
        } else {
            ABANTO_ARCH_LEGACY_X64
        };
        if domain_pages.len() < payload.len() {
            return Err(AepLoadError::DomainBufferTooSmall);
        }
        domain_pages[..payload.len()].copy_from_slice(payload);
        let (text_pages, rodata_pages) = wx
            .map(|w| (w.text_pages, w.rodata_pages))
            .unwrap_or((0, 0));
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: payload.len(),
            bss_len: 0,
            entry_offset_u64: hdr.entry_offset as u64,
            exit_offset_u64: hdr.exit_offset as u64,
            plaintext_len_u64: payload.len() as u64,
            bss_len_u64: 0,
            text_pages,
            rodata_pages,
            target_arch,
            pqc_encrypted: false,
        })
    }
}

/// Convenience wrapper decrypting directly into `abanto-os.aos`'s isolated static
/// `AEP_EXEC_IMAGE[32..]` `.bss` buffer (never touching heap or VFS).
pub fn verify_and_decrypt_staged(raw: &[u8]) -> Result<LoadedAepInfo, AepLoadError> {
    let out = unsafe { &mut *core::ptr::addr_of_mut!(AEP_EXEC_IMAGE) };
    load_and_decrypt_aep_into_domain(raw, &mut out[32..32 + AEP_MAX_IMAGE_BYTES])
}

/// Packs the already-verified, decrypted flat payload in `AEP_EXEC_IMAGE[32..]` with a clean
/// 32-byte `AepAppHeader` (`AEP8_FLAG_PQC_ENCRYPTED` cleared, `PQC8` envelope stripped) and
/// optional 32-byte `AbantoWxTrailer` so the Ring-0 kernel maps `.text`/`.rodata`/`.data+.bss`
/// with strict W^X permissions starting at `AEP_APP_BASE_VA`.
pub fn build_kernel_aep_image(info: &LoadedAepInfo) -> Option<&'static [u8]> {
    let pt_len = info.plaintext_len;
    let total_mem = pt_len.checked_add(info.bss_len)?;
    if pt_len == 0 || total_mem > AEP_MAX_IMAGE_BYTES {
        return None;
    }
    let out = unsafe { &mut *core::ptr::addr_of_mut!(AEP_EXEC_IMAGE) };
    if info.bss_len > 0 {
        out[32 + pt_len..32 + total_mem].fill(0);
    }
    let checksum = fnv1a_64(&out[32..32 + total_mem]);
    let clean_flags = info.window_flags & !AEP8_FLAG_PQC_ENCRYPTED;

    out[0..4].copy_from_slice(&AEP_MAGIC);
    out[4..6].copy_from_slice(&AEP_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&info.app_id.to_le_bytes());
    out[8..10].copy_from_slice(&info.app_rev.to_le_bytes());
    out[10..12].copy_from_slice(&clean_flags.to_le_bytes());
    out[12..16].copy_from_slice(&info.entry_offset.to_le_bytes());
    out[16..20].copy_from_slice(&info.exit_offset.to_le_bytes());
    out[20..24].copy_from_slice(&(total_mem as u32).to_le_bytes());
    out[24..32].copy_from_slice(&checksum.to_le_bytes());

    if info.text_pages > 0 {
        let pt_pages = ((pt_len + 4095) / 4096) as u32;
        let data_pages = pt_pages.saturating_sub(info.text_pages.saturating_add(info.rodata_pages));
        let bss_pages = ((info.bss_len + 4095) / 4096) as u32;
        let trailer = AbantoWxTrailer::new(info.text_pages, info.rodata_pages, data_pages, bss_pages)
            .with_arch(info.target_arch, 0);
        let t_off = 32 + total_mem;
        out[t_off..t_off + 32].copy_from_slice(&trailer.to_bytes());
        Some(&out[..t_off + 32])
    } else {
        Some(&out[..32 + total_mem])
    }
}

/// Volatile-zeroizes the isolated Ring-3 staging pages and flat exec image after handoff.
pub fn wipe_domain_pages(byte_count: usize) {
    let exec_img = unsafe { &mut *core::ptr::addr_of_mut!(AEP_EXEC_IMAGE) };
    let m = byte_count.saturating_add(64).min(exec_img.len());
    zeroize_bytes(&mut exec_img[..m]);
}

/// Volatile-zeroizes the streamed `.aep` staging buffer (`AEP_RAW_STREAM_STAGE`).
pub fn wipe_raw_stream_stage(byte_count: usize) {
    let stage = unsafe { &mut *core::ptr::addr_of_mut!(AEP_RAW_STREAM_STAGE) };
    let n = byte_count.min(stage.len());
    zeroize_bytes(&mut stage[..n]);
}
