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
use abanto_sdk::pqc_adm::{
    is_adm_pqc_signed, unseal_adm_pqc_in_place, verify_adm_pqc_signature, AdmPqcError,
    ADM_SEC_FLAG_SEALED,
};
use abanto_sdk::pqc_aep::zeroize_bytes;

/// Isolated zero-heap static `.bss` staging pages for verifying and unsealing `.adm` drivers.
static mut ADM_DOMAIN_PAGES: [u8; MAX_VFS_IO_BYTES] = [0; MAX_VFS_IO_BYTES];

/// Verified metadata extracted from an authentic `ADM8` v2 driver package.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LoadedAdmInfo {
    pub module_id: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub entry_offset: u32,
    pub unload_offset: u32,
    pub payload_len: usize,
    pub pqc_sealed: bool,
}

/// Errors emitted when rejecting unsigned, malformed, or tampered `.adm` drivers.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AdmLoadError {
    UnsignedDriver,
    TamperDetected(AdmPqcError),
    DomainBufferTooSmall,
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
        }
    }
}

/// Validates an `.adm` package strictly without writing anything to VFS or disk.
/// Rejects both unsigned legacy `ADM8` v1 binaries and any tampered `ADM8` v2 binary.
pub fn validate_adm_package(raw: &[u8]) -> Result<LoadedAdmInfo, AdmLoadError> {
    if !is_adm_pqc_signed(raw) {
        return Err(AdmLoadError::UnsignedDriver);
    }
    let (hdr, env) = verify_adm_pqc_signature(raw).map_err(AdmLoadError::TamperDetected)?;
    Ok(LoadedAdmInfo {
        module_id: hdr.module_id,
        pci_vendor_id: hdr.pci_vendor_id,
        pci_device_id: hdr.pci_device_id,
        entry_offset: hdr.entry_offset,
        unload_offset: hdr.unload_offset,
        payload_len: env.payload_len as usize,
        pqc_sealed: (env.sec_flags & ADM_SEC_FLAG_SEALED) != 0,
    })
}

/// Verifies the `ADM8` v2 PQC signature FIRST, then copies (and unseals in-place if
/// `ADM_SEC_FLAG_SEALED` is set) into the caller-provided isolated domain buffer.
pub fn load_and_verify_adm_into_domain(
    raw: &[u8],
    domain_pages: &mut [u8],
) -> Result<LoadedAdmInfo, AdmLoadError> {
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
    Ok(LoadedAdmInfo {
        module_id: hdr.module_id,
        pci_vendor_id: hdr.pci_vendor_id,
        pci_device_id: hdr.pci_device_id,
        entry_offset: hdr.entry_offset,
        unload_offset: hdr.unload_offset,
        payload_len: drv_len,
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

/// Volatile-zeroizes the isolated Ring-3 staging pages after module install/load handoff.
pub fn wipe_adm_domain_pages(byte_count: usize) {
    let domain_pages = unsafe { &mut *core::ptr::addr_of_mut!(ADM_DOMAIN_PAGES) };
    let n = byte_count.min(domain_pages.len());
    zeroize_bytes(&mut domain_pages[..n]);
}
