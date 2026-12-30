//! In-Memory Zero-Heap `ADM8` v2 Verifier & Optional Unsealer (`crates/abanto-os/src/adm_loader.rs`)
//!
//! Enforces strict Post-Quantum signature verification for external `.adm` drivers inside
//! `abanto-os.aos` before any Ring-3 mapping occurs:
//! - Unsigned legacy `.adm` binaries lacking `Adm8SecureHeader` (`b"ADMS"`, v2) are
//!   deterministically rejected (`AdmLoadError::UnsignedDriver`).
//! - Tampered `.adm` binaries (even 1 byte flipped in header, envelope, or payload) are
//!   rejected immediately before mapping or decryption.
//! - Sealed `ADM8` v2 drivers (`ADM_SEC_FLAG_SEALED`) are decrypted **in-place** inside
//!   static zero-heap `.bss` pages (`ADM_DOMAIN_PAGES`), never written decrypted to VFS/disk,
//!   and volatile-zeroized after handoff via `wipe_adm_domain_pages()`.

use crate::afs_v30::MAX_VFS_IO_BYTES;
use abanto_abi::module_format::{fnv1a_64, AbantoFatModuleHeader};
use abanto_abi::module_lifecycle::{
    AbantoWxTrailer, ABANTO_ARCH_AARCH64, ABANTO_ARCH_LEGACY_X64, ABANTO_ARCH_X86_64, ADM_MAGIC,
    ADM_VERSION,
};
use abanto_sdk::pqc_adm::{
    is_adm_pqc_signed, unseal_adm_pqc_in_place, verify_adm_pqc_signature, AdmPqcError,
    ADM_SEC_FLAG_SEALED,
};
use abanto_sdk::pqc_aep::zeroize_bytes;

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

#[inline(always)]
fn check_wx_target_arch(raw: &[u8], payload_end: usize) -> Result<u16, AdmLoadError> {
    if let Some(wx) = AbantoWxTrailer::parse_after_payload(raw, payload_end) {
        if !wx.is_compatible_with(host_arch_id()) {
            return Err(AdmLoadError::UnsupportedArch(wx.target_arch));
        }
        return Ok(wx.target_arch);
    }
    if host_arch_id() == ABANTO_ARCH_AARCH64 {
        return Err(AdmLoadError::UnsupportedArch(ABANTO_ARCH_LEGACY_X64));
    }
    Ok(ABANTO_ARCH_LEGACY_X64)
}

/// Isolated zero-heap static `.bss` staging pages for verifying and unsealing `.adm` drivers.
static mut ADM_DOMAIN_PAGES: [u8; MAX_VFS_IO_BYTES] = [0; MAX_VFS_IO_BYTES];

/// Isolated zero-heap static `.bss` buffer holding a kernel-compatible flat `ADM8` v1 image
/// (32-byte `AdmModuleHeader` + unlocked code payload with `ADMS` stripped + optional 32B `ABWX`)
/// for `sys_module_install`.
static mut ADM_KERNEL_IMAGE: [u8; 32 + MAX_VFS_IO_BYTES + 32] = [0; 32 + MAX_VFS_IO_BYTES + 32];

/// Verified metadata extracted from an authentic `ADM8` v2 driver package.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LoadedAdmInfo {
    pub module_id: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub entry_offset: u32,
    pub unload_offset: u32,
    pub payload_len: usize,
    pub bss_len: usize,
    pub text_pages: u32,
    pub rodata_pages: u32,
    pub target_arch: u16,
    pub pqc_sealed: bool,
}

impl LoadedAdmInfo {
    #[inline]
    pub const fn total_mem_len(&self) -> usize {
        self.payload_len.saturating_add(self.bss_len)
    }
}

/// Errors emitted when rejecting unsigned, malformed, or tampered `.adm` drivers.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AdmLoadError {
    UnsignedDriver,
    TamperDetected(AdmPqcError),
    DomainBufferTooSmall,
    UnsupportedArch(u16),
    InvalidFatContainer(&'static str),
}

impl AdmLoadError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsignedDriver => {
                "Unsigned ADM8 driver rejected (ADM8 v2 ADMS PQC signature required)"
            }
            Self::TamperDetected(AdmPqcError::AuthTagMismatch) => {
                "SLH-DSA/SHA3-256 auth tag mismatch (tampered .adm rejected)"
            }
            Self::TamperDetected(AdmPqcError::Poly1305Mismatch) => {
                "Poly1305 AEAD tag mismatch (tampered .adm rejected)"
            }
            Self::TamperDetected(AdmPqcError::ChecksumMismatch) => {
                "ADM8 FNV-1a checksum mismatch (tampered .adm rejected)"
            }
            Self::TamperDetected(AdmPqcError::NonceMismatch) => {
                "PQC nonce binding mismatch (tampered .adm rejected)"
            }
            Self::TamperDetected(AdmPqcError::MetadataMismatch) => {
                "ADM8 header/envelope metadata mismatch (tampered .adm rejected)"
            }
            Self::TamperDetected(AdmPqcError::Unsigned) => {
                "Unsigned ADM8 driver rejected (ADM8 v2 ADMS PQC signature required)"
            }
            Self::TamperDetected(_) => "ADM8 v2 PQC envelope validation failed",
            Self::DomainBufferTooSmall => "ADM8 payload exceeds isolated Ring-3 domain pages",
            Self::UnsupportedArch(_) => "ADM8 driver target_arch does not match host CPU architecture",
            Self::InvalidFatContainer(msg) => msg,
        }
    }
}

/// Validates an `.adm` package strictly without writing anything to VFS or disk.
/// Rejects both unsigned legacy `ADM8` v1 binaries and any tampered `ADM8` v2 binary.
pub fn validate_adm_package(raw: &[u8]) -> Result<LoadedAdmInfo, AdmLoadError> {
    let raw = AbantoFatModuleHeader::resolve_slice(raw)
        .map_err(AdmLoadError::InvalidFatContainer)?;
    if !is_adm_pqc_signed(raw) {
        return Err(AdmLoadError::UnsignedDriver);
    }
    let (hdr, env) = verify_adm_pqc_signature(raw).map_err(AdmLoadError::TamperDetected)?;
    let trailer_off = raw.len().saturating_sub(32);
    let target_arch = if AbantoWxTrailer::parse_after_payload(raw, trailer_off).is_some() {
        check_wx_target_arch(raw, trailer_off)?
    } else if host_arch_id() == ABANTO_ARCH_AARCH64 {
        return Err(AdmLoadError::UnsupportedArch(ABANTO_ARCH_LEGACY_X64));
    } else {
        ABANTO_ARCH_LEGACY_X64
    };
    Ok(LoadedAdmInfo {
        module_id: hdr.module_id,
        pci_vendor_id: hdr.pci_vendor_id,
        pci_device_id: hdr.pci_device_id,
        entry_offset: hdr.entry_offset,
        unload_offset: hdr.unload_offset,
        payload_len: env.payload_len as usize,
        bss_len: env.bss_len as usize,
        text_pages: env.reserved0 as u32,
        rodata_pages: env.reserved1 as u32,
        target_arch,
        pqc_sealed: (env.sec_flags & ADM_SEC_FLAG_SEALED) != 0,
    })
}

/// Verifies the `ADM8` v2 PQC signature FIRST, then copies (and unseals in-place if
/// `ADM_SEC_FLAG_SEALED` is set) into the caller-provided isolated domain buffer.
pub fn load_and_verify_adm_into_domain(
    raw: &[u8],
    domain_pages: &mut [u8],
) -> Result<LoadedAdmInfo, AdmLoadError> {
    let raw = AbantoFatModuleHeader::resolve_slice(raw).map_err(|msg| {
        zeroize_bytes(domain_pages);
        AdmLoadError::InvalidFatContainer(msg)
    })?;
    if !is_adm_pqc_signed(raw) {
        zeroize_bytes(domain_pages);
        return Err(AdmLoadError::UnsignedDriver);
    }
    let (hdr, env, drv_len) =
        unseal_adm_pqc_in_place(raw, domain_pages).map_err(|e| {
            zeroize_bytes(domain_pages);
            if e == AdmPqcError::OutputBufferTooSmall {
                AdmLoadError::DomainBufferTooSmall
            } else {
                AdmLoadError::TamperDetected(e)
            }
        })?;
    let trailer_off = raw.len().saturating_sub(32);
    let target_arch = if AbantoWxTrailer::parse_after_payload(raw, trailer_off).is_some() {
        check_wx_target_arch(raw, trailer_off).inspect_err(|_| zeroize_bytes(domain_pages))?
    } else if host_arch_id() == ABANTO_ARCH_AARCH64 {
        zeroize_bytes(domain_pages);
        return Err(AdmLoadError::UnsupportedArch(ABANTO_ARCH_LEGACY_X64));
    } else {
        ABANTO_ARCH_LEGACY_X64
    };
    Ok(LoadedAdmInfo {
        module_id: hdr.module_id,
        pci_vendor_id: hdr.pci_vendor_id,
        pci_device_id: hdr.pci_device_id,
        entry_offset: hdr.entry_offset,
        unload_offset: hdr.unload_offset,
        payload_len: drv_len,
        bss_len: env.bss_len as usize,
        text_pages: env.reserved0 as u32,
        rodata_pages: env.reserved1 as u32,
        target_arch,
        pqc_sealed: (env.sec_flags & ADM_SEC_FLAG_SEALED) != 0,
    })
}

/// Verifies the `ADM8` v2 PQC signature FIRST, rejects unsigned or tampered binaries,
/// and unlocks/decrypts sealed payloads **in-place** inside `abanto-os.aos`'s static `.bss`
/// Ring-3 domain pages (`ADM_DOMAIN_PAGES`, strict zero-heap).
pub fn verify_and_unlock_adm_in_place(raw: &[u8]) -> Result<LoadedAdmInfo, AdmLoadError> {
    let domain_pages = unsafe { &mut *core::ptr::addr_of_mut!(ADM_DOMAIN_PAGES) };
    load_and_verify_adm_into_domain(raw, domain_pages)
}

/// Alias delegating to `verify_and_unlock_adm_in_place`.
#[inline]
pub fn verify_and_stage_adm(raw: &[u8]) -> Result<LoadedAdmInfo, AdmLoadError> {
    verify_and_unlock_adm_in_place(raw)
}

/// Packs the already-verified, unlocked flat payload from `ADM_DOMAIN_PAGES` with a
/// clean 32-byte `AdmModuleHeader` (no `ADMS` envelope) and optional 32-byte `AbantoWxTrailer`
/// so the Ring-0 kernel maps `.text`/`.rodata`/`.data+.bss` with strict W^X permissions
/// starting at `ADM_MODULE_BASE_VA = 0x2000000`.
pub fn build_kernel_adm_image(info: &LoadedAdmInfo) -> Option<&'static [u8]> {
    let payload_len = info.payload_len;
    let total_mem = payload_len.checked_add(info.bss_len)?;
    if payload_len == 0 || total_mem > MAX_VFS_IO_BYTES {
        return None;
    }
    let domain_pages = unsafe { &*core::ptr::addr_of!(ADM_DOMAIN_PAGES) };
    let out = unsafe { &mut *core::ptr::addr_of_mut!(ADM_KERNEL_IMAGE) };
    out[32..32 + payload_len].copy_from_slice(&domain_pages[..payload_len]);
    if info.bss_len > 0 {
        out[32 + payload_len..32 + total_mem].fill(0);
    }
    let checksum = fnv1a_64(&out[32..32 + total_mem]);

    out[0..4].copy_from_slice(&ADM_MAGIC);
    out[4..6].copy_from_slice(&ADM_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&info.module_id.to_le_bytes());
    out[8..10].copy_from_slice(&info.pci_vendor_id.to_le_bytes());
    out[10..12].copy_from_slice(&info.pci_device_id.to_le_bytes());
    out[12..16].copy_from_slice(&info.entry_offset.to_le_bytes());
    out[16..20].copy_from_slice(&info.unload_offset.to_le_bytes());
    out[20..24].copy_from_slice(&(total_mem as u32).to_le_bytes());
    out[24..32].copy_from_slice(&checksum.to_le_bytes());

    if info.text_pages > 0 {
        let init_pages = ((payload_len + 4095) / 4096) as u32;
        let data_pages =
            init_pages.saturating_sub(info.text_pages.saturating_add(info.rodata_pages));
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

/// Volatile-zeroizes the isolated Ring-3 staging pages and flat kernel image after handoff.
pub fn wipe_adm_domain_pages(byte_count: usize) {
    let domain_pages = unsafe { &mut *core::ptr::addr_of_mut!(ADM_DOMAIN_PAGES) };
    let n = byte_count.min(domain_pages.len());
    zeroize_bytes(&mut domain_pages[..n]);
    let kernel_img = unsafe { &mut *core::ptr::addr_of_mut!(ADM_KERNEL_IMAGE) };
    let m = byte_count.saturating_add(64).min(kernel_img.len());
    zeroize_bytes(&mut kernel_img[..m]);
}
