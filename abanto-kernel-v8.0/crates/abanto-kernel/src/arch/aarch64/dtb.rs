//! Zero-Dependency `#![no_std]` Flattened Device Tree (FDT/DTB) & ACPI MADT/SPCR Discovery
//! for AArch64 (`crates/abanto-kernel/src/arch/aarch64/dtb.rs`).
//!
//! Dynamically discovers:
//! - ARM PrimeCell PL011 UART MMIO base (`arm,pl011` or ACPI `SPCR`)
//! - ARM GICv2/v3 Distributor (`GICD`), Redistributor (`GICR`), and CPU Interface (`GICC`)
//!   MMIO bases (`arm,cortex-a15-gic`, `arm,gic-400`, `arm,gic-v3`, or ACPI `MADT`)
//!
//! Falls back to QEMU `virt` addresses only when neither DTB nor ACPI provides valid bases.

use super::gic::{QEMU_VIRT_GICC_PHYS, QEMU_VIRT_GICD_PHYS, QEMU_VIRT_GICR_PHYS};
use super::pl011::QEMU_VIRT_PL011_PHYS;

pub const FDT_MAGIC: u32 = 0xD00D_FEED;

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_NOP: u32 = 0x0000_0004;
const FDT_END: u32 = 0x0000_0009;

const MAX_DTB_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_NODE_DEPTH: usize = 16;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DiscoverySource {
    Dtb,
    Acpi,
    DtbAndAcpi,
    QemuVirtFallback,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Arm64PlatformBases {
    pub pl011_phys: u64,
    pub gicd_phys: u64,
    pub gicr_phys: u64,
    pub gicc_phys: u64,
    pub gic_version: u8,
    pub source: DiscoverySource,
}

impl Arm64PlatformBases {
    pub const fn empty() -> Self {
        Self {
            pl011_phys: 0,
            gicd_phys: 0,
            gicr_phys: 0,
            gicc_phys: 0,
            gic_version: 0,
            source: DiscoverySource::QemuVirtFallback,
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum NodeKind {
    Other,
    Pl011,
    GicV2,
    GicV3,
}

#[derive(Copy, Clone)]
struct NodeFrame {
    addr_cells: u32,
    size_cells: u32,
    kind: NodeKind,
    reg_base0: u64,
    reg_base1: u64,
    reg_count: u8,
}

impl NodeFrame {
    const fn default_root() -> Self {
        Self {
            addr_cells: 2,
            size_cells: 2,
            kind: NodeKind::Other,
            reg_base0: 0,
            reg_base1: 0,
            reg_count: 0,
        }
    }
}

#[inline(always)]
fn read_be_u32(slice: &[u8], off: usize) -> Option<u32> {
    let b = slice.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline(always)]
fn read_le_u16(slice: &[u8], off: usize) -> Option<u16> {
    let b = slice.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline(always)]
fn read_le_u32(slice: &[u8], off: usize) -> Option<u32> {
    let b = slice.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline(always)]
fn read_le_u64(slice: &[u8], off: usize) -> Option<u64> {
    let b = slice.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline(always)]
fn align_up_4(v: usize) -> Option<usize> {
    v.checked_add(3).map(|x| x & !3)
}

fn cstr_from_slice(bytes: &[u8], off: usize) -> Option<&[u8]> {
    let tail = bytes.get(off..)?;
    let mut end = 0usize;
    while end < tail.len() && tail[end] != 0 {
        end += 1;
    }
    if end == tail.len() {
        return None;
    }
    Some(&tail[..end])
}

/// Checks whether a NUL-separated FDT `compatible` property contains `needle`.
fn compat_list_contains(prop_val: &[u8], needle: &[u8]) -> bool {
    let mut start = 0usize;
    while start < prop_val.len() {
        let mut end = start;
        while end < prop_val.len() && prop_val[end] != 0 {
            end += 1;
        }
        if &prop_val[start..end] == needle {
            return true;
        }
        start = end.saturating_add(1);
    }
    false
}

fn read_cells(prop_val: &[u8], off: usize, cells: u32) -> Option<u64> {
    match cells {
        0 => Some(0),
        1 => read_be_u32(prop_val, off).map(|v| v as u64),
        2 => {
            let hi = read_be_u32(prop_val, off)? as u64;
            let lo = read_be_u32(prop_val, off.checked_add(4)?)? as u64;
            Some((hi << 32) | lo)
        }
        _ => None,
    }
}

fn parse_reg_bases(prop_val: &[u8], addr_cells: u32, size_cells: u32) -> (u64, u64, u8) {
    let entry_cells = addr_cells.saturating_add(size_cells);
    let entry_bytes = match (entry_cells as usize).checked_mul(4) {
        Some(n) if n > 0 => n,
        _ => return (0, 0, 0),
    };
    let mut base0 = 0u64;
    let mut base1 = 0u64;
    let mut count = 0u8;
    if prop_val.len() >= entry_bytes {
        if let Some(a0) = read_cells(prop_val, 0, addr_cells) {
            base0 = a0;
            count = 1;
        }
    }
    if let Some(second_off) = entry_bytes.checked_mul(2) {
        if prop_val.len() >= second_off {
            if let Some(a1) = read_cells(prop_val, entry_bytes, addr_cells) {
                base1 = a1;
                count = 2;
            }
        }
    }
    (base0, base1, count)
}

fn apply_node_to_bases(frame: &NodeFrame, out: &mut Arm64PlatformBases) {
    match frame.kind {
        NodeKind::Pl011 => {
            if out.pl011_phys == 0 && frame.reg_count >= 1 && frame.reg_base0 != 0 {
                out.pl011_phys = frame.reg_base0;
            }
        }
        NodeKind::GicV2 => {
            if out.gicd_phys == 0 && frame.reg_count >= 1 && frame.reg_base0 != 0 {
                out.gicd_phys = frame.reg_base0;
            }
            if out.gicc_phys == 0 && frame.reg_count >= 2 && frame.reg_base1 != 0 {
                out.gicc_phys = frame.reg_base1;
            }
            if out.gic_version == 0 && (frame.reg_base0 != 0 || frame.reg_base1 != 0) {
                out.gic_version = 2;
            }
        }
        NodeKind::GicV3 => {
            if out.gicd_phys == 0 && frame.reg_count >= 1 && frame.reg_base0 != 0 {
                out.gicd_phys = frame.reg_base0;
            }
            if out.gicr_phys == 0 && frame.reg_count >= 2 && frame.reg_base1 != 0 {
                out.gicr_phys = frame.reg_base1;
            }
            if frame.reg_base0 != 0 {
                out.gic_version = 3;
            }
        }
        NodeKind::Other => {}
    }
}

/// Parses a Flattened Device Tree (`.dtb`, magic `0xD00D_FEED`) at virtual address `dtb_va`.
pub fn parse_dtb_platform(dtb_va: u64) -> Option<Arm64PlatformBases> {
    if dtb_va == 0 {
        return None;
    }
    let hdr = unsafe { core::slice::from_raw_parts(dtb_va as *const u8, 40) };
    if read_be_u32(hdr, 0)? != FDT_MAGIC {
        return None;
    }
    let totalsize = read_be_u32(hdr, 4)? as usize;
    let off_dt_struct = read_be_u32(hdr, 8)? as usize;
    let off_dt_strings = read_be_u32(hdr, 12)? as usize;
    let size_dt_strings = read_be_u32(hdr, 32)? as usize;
    let size_dt_struct = read_be_u32(hdr, 36)? as usize;

    if totalsize < 40 || totalsize > MAX_DTB_SCAN_BYTES {
        return None;
    }
    let struct_end = off_dt_struct.checked_add(size_dt_struct)?;
    let strings_end = off_dt_strings.checked_add(size_dt_strings)?;
    if struct_end > totalsize || strings_end > totalsize {
        return None;
    }

    let blob = unsafe { core::slice::from_raw_parts(dtb_va as *const u8, totalsize) };
    let dt_struct = &blob[off_dt_struct..struct_end];
    let dt_strings = &blob[off_dt_strings..strings_end];

    let mut out = Arm64PlatformBases::empty();
    let mut stack = [NodeFrame::default_root(); MAX_NODE_DEPTH];
    let mut depth = 0usize;
    let mut pos = 0usize;

    while pos + 4 <= dt_struct.len() {
        let token = read_be_u32(dt_struct, pos)?;
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let name = cstr_from_slice(dt_struct, pos)?;
                pos = align_up_4(pos.checked_add(name.len())?.checked_add(1)?)?;
                let (parent_ac, parent_sc) = if depth > 0 && depth <= MAX_NODE_DEPTH {
                    let p = &stack[depth - 1];
                    (p.addr_cells, p.size_cells)
                } else {
                    (2, 2)
                };
                if depth < MAX_NODE_DEPTH {
                    stack[depth] = NodeFrame {
                        addr_cells: parent_ac,
                        size_cells: parent_sc,
                        kind: NodeKind::Other,
                        reg_base0: 0,
                        reg_base1: 0,
                        reg_count: 0,
                    };
                }
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if depth < MAX_NODE_DEPTH {
                    apply_node_to_bases(&stack[depth], &mut out);
                }
            }
            FDT_PROP => {
                let prop_len = read_be_u32(dt_struct, pos)? as usize;
                let name_off = read_be_u32(dt_struct, pos.checked_add(4)?)? as usize;
                pos = pos.checked_add(8)?;
                let val_end = pos.checked_add(prop_len)?;
                let val = dt_struct.get(pos..val_end)?;
                pos = align_up_4(val_end)?;

                if depth == 0 || depth > MAX_NODE_DEPTH {
                    continue;
                }
                let Some(prop_name) = cstr_from_slice(dt_strings, name_off) else {
                    continue;
                };

                let parent_ac = if depth >= 2 {
                    stack[depth - 2].addr_cells
                } else {
                    2
                };
                let parent_sc = if depth >= 2 {
                    stack[depth - 2].size_cells
                } else {
                    2
                };
                let cur = &mut stack[depth - 1];

                if prop_name == b"#address-cells" && val.len() >= 4 {
                    if let Some(ac) = read_be_u32(val, 0) {
                        cur.addr_cells = ac;
                    }
                } else if prop_name == b"#size-cells" && val.len() >= 4 {
                    if let Some(sc) = read_be_u32(val, 0) {
                        cur.size_cells = sc;
                    }
                } else if prop_name == b"compatible" {
                    if compat_list_contains(val, b"arm,pl011") {
                        cur.kind = NodeKind::Pl011;
                    } else if compat_list_contains(val, b"arm,gic-v3") {
                        cur.kind = NodeKind::GicV3;
                    } else if compat_list_contains(val, b"arm,cortex-a15-gic")
                        || compat_list_contains(val, b"arm,gic-400")
                    {
                        cur.kind = NodeKind::GicV2;
                    }
                } else if prop_name == b"reg" {
                    let (b0, b1, cnt) = parse_reg_bases(val, parent_ac, parent_sc);
                    cur.reg_base0 = b0;
                    cur.reg_base1 = b1;
                    cur.reg_count = cnt;
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }

    if out.pl011_phys != 0 || out.gicd_phys != 0 || out.gicr_phys != 0 || out.gicc_phys != 0 {
        out.source = DiscoverySource::Dtb;
        Some(out)
    } else {
        None
    }
}

/// Parses ACPI `MADT` (`APIC`) for GICv2/v3 MMIO bases and `SPCR` for PL011 UART base
/// starting from an RSDP physical address mapped through `hhdm_offset`.
pub fn parse_acpi_arm64_platform(rsdp_phys: u64, hhdm_offset: u64) -> Option<Arm64PlatformBases> {
    if rsdp_phys == 0 {
        return None;
    }
    let rsdp_va = hhdm_offset.checked_add(rsdp_phys)?;
    let rsdp = unsafe { core::slice::from_raw_parts(rsdp_va as *const u8, 36) };
    if &rsdp[0..8] != b"RSD PTR " {
        return None;
    }
    let revision = rsdp[15];
    let (sdt_phys, entry_size) = if revision >= 2 {
        let xsdt = read_le_u64(rsdp, 24)?;
        if xsdt != 0 {
            (xsdt, 8usize)
        } else {
            (read_le_u32(rsdp, 16)? as u64, 4usize)
        }
    } else {
        (read_le_u32(rsdp, 16)? as u64, 4usize)
    };
    if sdt_phys == 0 {
        return None;
    }

    let sdt_hdr_va = hhdm_offset.checked_add(sdt_phys)?;
    let sdt_hdr = unsafe { core::slice::from_raw_parts(sdt_hdr_va as *const u8, 36) };
    let sdt_len = read_le_u32(sdt_hdr, 4)? as usize;
    if sdt_len < 36 || sdt_len > 256 * 1024 {
        return None;
    }
    let sdt = unsafe { core::slice::from_raw_parts(sdt_hdr_va as *const u8, sdt_len) };

    let mut out = Arm64PlatformBases::empty();
    let mut off = 36usize;
    while off + entry_size <= sdt.len() {
        let tbl_phys = if entry_size == 8 {
            read_le_u64(sdt, off)?
        } else {
            read_le_u32(sdt, off)? as u64
        };
        off += entry_size;
        if tbl_phys == 0 {
            continue;
        }
        let Some(tbl_va) = hhdm_offset.checked_add(tbl_phys) else {
            continue;
        };
        let thdr = unsafe { core::slice::from_raw_parts(tbl_va as *const u8, 36) };
        let sig = &thdr[0..4];
        let Some(tlen_u32) = read_le_u32(thdr, 4) else {
            continue;
        };
        let tlen = tlen_u32 as usize;
        if tlen < 36 || tlen > 256 * 1024 {
            continue;
        }
        let tbl = unsafe { core::slice::from_raw_parts(tbl_va as *const u8, tlen) };

        if sig == b"APIC" {
            // MADT entries begin at byte offset 44 on ARM64/x86.
            let mut m = 44usize;
            while m + 2 <= tbl.len() {
                let rtype = tbl[m];
                let rlen = tbl[m + 1] as usize;
                if rlen < 2 || m + rlen > tbl.len() {
                    break;
                }
                let rec = &tbl[m..m + rlen];
                match rtype {
                    // GIC CPU Interface (GICC) Structure
                    0x0B if rec.len() >= 40 => {
                        if let Some(gicc) = read_le_u64(rec, 32) {
                            if out.gicc_phys == 0 && gicc != 0 {
                                out.gicc_phys = gicc;
                            }
                        }
                    }
                    // GIC Distributor (GICD) Structure
                    0x0C if rec.len() >= 24 => {
                        if let Some(gicd) = read_le_u64(rec, 8) {
                            if out.gicd_phys == 0 && gicd != 0 {
                                out.gicd_phys = gicd;
                            }
                        }
                        let gic_ver = rec[20];
                        if gic_ver > out.gic_version {
                            out.gic_version = gic_ver;
                        }
                    }
                    // GIC Redistributor (GICR) Structure
                    0x0E if rec.len() >= 16 => {
                        if let Some(gicr) = read_le_u64(rec, 4) {
                            if out.gicr_phys == 0 && gicr != 0 {
                                out.gicr_phys = gicr;
                            }
                        }
                    }
                    _ => {}
                }
                m += rlen;
            }
        } else if sig == b"SPCR" && tbl.len() >= 52 {
            // SPCR Base Address GAS starts at offset 40 (address_space_id=0 => System Memory MMIO).
            let addr_space = tbl[40];
            if addr_space == 0 {
                if let Some(uart_base) = read_le_u64(tbl, 44) {
                    if out.pl011_phys == 0 && uart_base != 0 {
                        out.pl011_phys = uart_base;
                    }
                }
            }
            let _ = read_le_u16(tbl, 36);
        }
    }

    if out.pl011_phys != 0 || out.gicd_phys != 0 || out.gicr_phys != 0 || out.gicc_phys != 0 {
        out.source = DiscoverySource::Acpi;
        Some(out)
    } else {
        None
    }
}

/// Discovers ARM64 PL011 and GICv2/v3 MMIO bases dynamically from DTB first,
/// filling any missing fields from ACPI `MADT`/`SPCR`, and falling back to
/// QEMU `virt` addresses only when neither firmware table provides a base.
pub fn discover_platform(dtb_phys: u64, rsdp_phys: u64, hhdm_offset: u64) -> Arm64PlatformBases {
    let dtb_va = if dtb_phys != 0 {
        hhdm_offset.saturating_add(dtb_phys)
    } else {
        0
    };
    let from_dtb = parse_dtb_platform(dtb_va);
    let from_acpi = parse_acpi_arm64_platform(rsdp_phys, hhdm_offset);

    let mut out = Arm64PlatformBases::empty();
    let mut got_dtb = false;
    let mut got_acpi = false;

    if let Some(d) = from_dtb {
        out = d;
        got_dtb = true;
    }
    if let Some(a) = from_acpi {
        got_acpi = true;
        if out.pl011_phys == 0 {
            out.pl011_phys = a.pl011_phys;
        }
        if out.gicd_phys == 0 {
            out.gicd_phys = a.gicd_phys;
        }
        if out.gicr_phys == 0 {
            out.gicr_phys = a.gicr_phys;
        }
        if out.gicc_phys == 0 {
            out.gicc_phys = a.gicc_phys;
        }
        if out.gic_version == 0 {
            out.gic_version = a.gic_version;
        }
    }

    out.source = match (got_dtb, got_acpi) {
        (true, true) => DiscoverySource::DtbAndAcpi,
        (true, false) => DiscoverySource::Dtb,
        (false, true) => DiscoverySource::Acpi,
        (false, false) => DiscoverySource::QemuVirtFallback,
    };

    // Safe fallback to QEMU `virt` machine bases only if firmware tables omitted them.
    if out.pl011_phys == 0 {
        out.pl011_phys = QEMU_VIRT_PL011_PHYS;
    }
    if out.gicd_phys == 0 {
        out.gicd_phys = QEMU_VIRT_GICD_PHYS;
    }
    if out.gicr_phys == 0 && out.gic_version == 3 {
        out.gicr_phys = QEMU_VIRT_GICR_PHYS;
    }
    if out.gicc_phys == 0 && out.gic_version != 3 {
        out.gicc_phys = QEMU_VIRT_GICC_PHYS;
    }
    out
}
