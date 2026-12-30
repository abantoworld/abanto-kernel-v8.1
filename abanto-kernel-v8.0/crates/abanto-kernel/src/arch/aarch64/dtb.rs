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
use crate::hw::acpi::EcamRegion;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

pub const FDT_MAGIC: u32 = 0xD00D_FEED;

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_NOP: u32 = 0x0000_0004;
const FDT_END: u32 = 0x0000_0009;

const MAX_DTB_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_NODE_DEPTH: usize = 16;
const MAX_DTB_CPUS: usize = 64;
const MAX_PCI_IRQ_MAP_ENTRIES: usize = 32;

static DTB_ECAM_PHYS: AtomicU64 = AtomicU64::new(0);
static DTB_ECAM_START_BUS: AtomicU8 = AtomicU8::new(0);
static DTB_ECAM_END_BUS: AtomicU8 = AtomicU8::new(0);
static DTB_CPU_COUNT: AtomicU32 = AtomicU32::new(1);
static DTB_CPU_MPIDRS: [AtomicU64; MAX_DTB_CPUS] = [const { AtomicU64::new(0) }; MAX_DTB_CPUS];
static DTB_PSCI_IS_SMC: AtomicBool = AtomicBool::new(false);
static DTB_PCI_IRQ_MAP: [AtomicU64; MAX_PCI_IRQ_MAP_ENTRIES] =
    [const { AtomicU64::new(0) }; MAX_PCI_IRQ_MAP_ENTRIES];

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
    pub uart_is_ns16550: bool,
    pub uart_reg_shift: u8,
    pub gicd_phys: u64,
    pub gicr_phys: u64,
    pub gicc_phys: u64,
    pub gic_version: u8,
    pub pcie_ecam_phys: u64,
    pub pcie_ecam_size: u64,
    pub pcie_start_bus: u8,
    pub pcie_end_bus: u8,
    pub cpu_count: u32,
    pub psci_is_smc: bool,
    pub source: DiscoverySource,
}

impl Arm64PlatformBases {
    pub const fn empty() -> Self {
        Self {
            pl011_phys: 0,
            uart_is_ns16550: false,
            uart_reg_shift: 0,
            gicd_phys: 0,
            gicr_phys: 0,
            gicc_phys: 0,
            gic_version: 0,
            pcie_ecam_phys: 0,
            pcie_ecam_size: 0,
            pcie_start_bus: 0,
            pcie_end_bus: 0,
            cpu_count: 1,
            psci_is_smc: false,
            source: DiscoverySource::QemuVirtFallback,
        }
    }
}

/// Returns a dynamically discovered DTB `pci-host-ecam-generic` region, if present.
pub fn discovered_pcie_ecam() -> Option<EcamRegion> {
    let base_phys = DTB_ECAM_PHYS.load(Ordering::Acquire);
    if base_phys == 0 {
        return None;
    }
    let start_bus = DTB_ECAM_START_BUS.load(Ordering::Acquire);
    let end_bus = DTB_ECAM_END_BUS.load(Ordering::Acquire).max(start_bus);
    Some(EcamRegion {
        base_phys,
        segment: 0,
        start_bus,
        end_bus,
    })
}

#[inline]
pub fn discovered_cpu_count() -> u32 {
    DTB_CPU_COUNT.load(Ordering::Acquire).max(1)
}

#[inline]
pub fn discovered_cpu_mpidr(idx: u32) -> u64 {
    let i = idx as usize;
    if i < MAX_DTB_CPUS {
        DTB_CPU_MPIDRS[i].load(Ordering::Acquire)
    } else {
        idx as u64
    }
}

#[inline]
pub fn discovered_psci_is_smc() -> bool {
    DTB_PSCI_IS_SMC.load(Ordering::Acquire)
}

/// Resolves a PCIe (bus, dev, INTx pin 1..=4) to its GIC INTID (`spi + 32`) using DTB `interrupt-map`.
pub fn lookup_pci_spi(bus: u8, dev: u8, pin: u8) -> Option<u32> {
    if pin == 0 || pin > 4 {
        return None;
    }
    let bdf_masked = ((bus as u32) << 8) | ((dev as u32 & 0x1F) << 3);
    for slot in DTB_PCI_IRQ_MAP.iter() {
        let entry = slot.load(Ordering::Acquire);
        if (entry & 1) == 0 {
            continue;
        }
        let ent_bdf = ((entry >> 8) & 0xFFFF) as u32;
        let ent_pin = ((entry >> 24) & 0xFF) as u8;
        let ent_mask_bdf = ((entry >> 48) & 0xFFFF) as u32;
        if (bdf_masked & ent_mask_bdf) == (ent_bdf & ent_mask_bdf) && ent_pin == pin {
            return Some(((entry >> 32) & 0xFFFF) as u32);
        }
    }
    None
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum NodeKind {
    Other,
    Pl011,
    Ns16550Mmio,
    GicV2,
    GicV3,
    PciHostEcam,
    Cpu,
    Psci,
}

#[derive(Copy, Clone)]
struct NodeFrame {
    addr_cells: u32,
    size_cells: u32,
    kind: NodeKind,
    reg_base0: u64,
    reg_size0: u64,
    reg_base1: u64,
    reg_count: u8,
    reg_shift: u8,
    bus_start: u8,
    bus_end: u8,
    is_cpu_name: bool,
    psci_smc: Option<bool>,
    pci_irq_mask_bdf: u16,
}

impl NodeFrame {
    const fn default_root() -> Self {
        Self {
            addr_cells: 2,
            size_cells: 2,
            kind: NodeKind::Other,
            reg_base0: 0,
            reg_size0: 0,
            reg_base1: 0,
            reg_count: 0,
            reg_shift: 0,
            bus_start: 0,
            bus_end: 31,
            is_cpu_name: false,
            psci_smc: None,
            pci_irq_mask_bdf: 0x00F8, // dev[4:0] masked by default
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

fn parse_reg_bases_and_size(prop_val: &[u8], addr_cells: u32, size_cells: u32) -> (u64, u64, u64, u8) {
    let entry_cells = addr_cells.saturating_add(size_cells);
    let entry_bytes = match (entry_cells as usize).checked_mul(4) {
        Some(n) if n > 0 => n,
        _ => return (0, 0, 0, 0),
    };
    let mut base0 = 0u64;
    let mut size0 = 0u64;
    let mut base1 = 0u64;
    let mut count = 0u8;
    if prop_val.len() >= entry_bytes {
        if let Some(a0) = read_cells(prop_val, 0, addr_cells) {
            base0 = a0;
            if let Some(sz_off) = (addr_cells as usize).checked_mul(4) {
                size0 = read_cells(prop_val, sz_off, size_cells).unwrap_or(0);
            }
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
    (base0, size0, base1, count)
}

fn apply_node_to_bases(
    frame: &NodeFrame,
    out: &mut Arm64PlatformBases,
    mpidrs: &mut [u64; MAX_DTB_CPUS],
    cpu_cnt: &mut u32,
) {
    match frame.kind {
        NodeKind::Pl011 => {
            if out.pl011_phys == 0 && frame.reg_count >= 1 && frame.reg_base0 != 0 {
                out.pl011_phys = frame.reg_base0;
                out.uart_is_ns16550 = false;
                out.uart_reg_shift = 0;
            }
        }
        NodeKind::Ns16550Mmio => {
            if out.pl011_phys == 0 && frame.reg_count >= 1 && frame.reg_base0 != 0 {
                out.pl011_phys = frame.reg_base0;
                out.uart_is_ns16550 = true;
                out.uart_reg_shift = frame.reg_shift;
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
        NodeKind::PciHostEcam => {
            if out.pcie_ecam_phys == 0 && frame.reg_count >= 1 && frame.reg_base0 != 0 {
                out.pcie_ecam_phys = frame.reg_base0;
                out.pcie_ecam_size = frame.reg_size0;
                out.pcie_start_bus = frame.bus_start;
                let max_end_from_size = if frame.reg_size0 >= (1 << 20) {
                    let buses = (frame.reg_size0 >> 20).min(256) as u16;
                    frame
                        .bus_start
                        .saturating_add(buses.saturating_sub(1) as u8)
                } else {
                    frame.bus_end
                };
                out.pcie_end_bus = frame.bus_end.min(max_end_from_size).max(frame.bus_start);
            }
        }
        NodeKind::Cpu => {
            if frame.reg_count >= 1 && (*cpu_cnt as usize) < MAX_DTB_CPUS {
                mpidrs[*cpu_cnt as usize] = frame.reg_base0;
                *cpu_cnt += 1;
            }
        }
        NodeKind::Psci => {
            if let Some(smc) = frame.psci_smc {
                out.psci_is_smc = smc;
            }
        }
        NodeKind::Other => {}
    }
}

fn parse_pci_interrupt_map(prop_val: &[u8], bdf_mask: u16) {
    // Supported parent GIC cell layouts per row:
    // - 8 cells (32B): child(3) + pin(1) + phandle(1) + gic_spi(3) [QEMU virt]
    // - 9 cells (36B): child(3) + pin(1) + phandle(1) + gic_addr(1) + gic_spi(3)
    // - 10 cells (40B): child(3) + pin(1) + phandle(1) + gic_addr(2) + gic_spi(3)
    let row_bytes = if prop_val.len() % 32 == 0 {
        32usize
    } else if prop_val.len() % 40 == 0 {
        40usize
    } else if prop_val.len() % 36 == 0 {
        36usize
    } else {
        return;
    };
    let spi_cell_off = row_bytes - 12;
    let count = (prop_val.len() / row_bytes).min(MAX_PCI_IRQ_MAP_ENTRIES);
    for i in 0..count {
        let base = i * row_bytes;
        let (Some(child_hi), Some(pin), Some(irq_type), Some(irq_num)) = (
            read_be_u32(prop_val, base),
            read_be_u32(prop_val, base + 12),
            read_be_u32(prop_val, base + spi_cell_off),
            read_be_u32(prop_val, base + spi_cell_off + 4),
        ) else {
            continue;
        };
        // GIC interrupt specifier type 0 = SPI -> INTID = irq_num + 32
        if irq_type == 0 && (1..=4).contains(&pin) && irq_num < 988 {
            let bdf = ((child_hi >> 8) & 0xFFFF) as u16;
            let intid = irq_num + 32;
            let packed = 1u64
                | ((bdf as u64) << 8)
                | ((pin as u64 & 0xFF) << 24)
                | ((intid as u64) << 32)
                | ((bdf_mask as u64) << 48);
            DTB_PCI_IRQ_MAP[i].store(packed, Ordering::Release);
        }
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
    let mut dtb_mpidrs = [0u64; MAX_DTB_CPUS];
    let mut dtb_cpu_cnt = 0u32;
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
                let is_cpu_name = name == b"cpu" || name.starts_with(b"cpu@");
                if depth < MAX_NODE_DEPTH {
                    stack[depth] = NodeFrame {
                        addr_cells: parent_ac,
                        size_cells: parent_sc,
                        kind: if is_cpu_name {
                            NodeKind::Cpu
                        } else if name == b"psci" || name.starts_with(b"psci@") {
                            NodeKind::Psci
                        } else {
                            NodeKind::Other
                        },
                        reg_base0: 0,
                        reg_size0: 0,
                        reg_base1: 0,
                        reg_count: 0,
                        reg_shift: 0,
                        bus_start: 0,
                        bus_end: 31,
                        is_cpu_name,
                        psci_smc: None,
                        pci_irq_mask_bdf: 0x00F8,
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
                    apply_node_to_bases(&stack[depth], &mut out, &mut dtb_mpidrs, &mut dtb_cpu_cnt);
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
                } else if prop_name == b"device_type" && compat_list_contains(val, b"cpu") {
                    cur.kind = NodeKind::Cpu;
                } else if prop_name == b"method" && cur.kind == NodeKind::Psci {
                    if compat_list_contains(val, b"smc") {
                        cur.psci_smc = Some(true);
                    } else if compat_list_contains(val, b"hvc") {
                        cur.psci_smc = Some(false);
                    }
                } else if prop_name == b"compatible" {
                    if compat_list_contains(val, b"arm,pl011") {
                        cur.kind = NodeKind::Pl011;
                    } else if compat_list_contains(val, b"ns16550a")
                        || compat_list_contains(val, b"ns16550")
                        || compat_list_contains(val, b"snps,dw-apb-uart")
                    {
                        cur.kind = NodeKind::Ns16550Mmio;
                    } else if compat_list_contains(val, b"arm,gic-v3") {
                        cur.kind = NodeKind::GicV3;
                    } else if compat_list_contains(val, b"arm,cortex-a15-gic")
                        || compat_list_contains(val, b"arm,gic-400")
                    {
                        cur.kind = NodeKind::GicV2;
                    } else if compat_list_contains(val, b"pci-host-ecam-generic") {
                        cur.kind = NodeKind::PciHostEcam;
                    } else if compat_list_contains(val, b"arm,psci-1.0")
                        || compat_list_contains(val, b"arm,psci-0.2")
                        || compat_list_contains(val, b"arm,psci")
                    {
                        cur.kind = NodeKind::Psci;
                    } else if cur.is_cpu_name {
                        cur.kind = NodeKind::Cpu;
                    }
                } else if prop_name == b"reg" {
                    let eff_sc = if cur.kind == NodeKind::Cpu { 0 } else { parent_sc };
                    let (b0, s0, b1, cnt) = parse_reg_bases_and_size(val, parent_ac, eff_sc);
                    cur.reg_base0 = b0;
                    cur.reg_size0 = s0;
                    cur.reg_base1 = b1;
                    cur.reg_count = cnt;
                } else if prop_name == b"reg-shift" && val.len() >= 4 {
                    if let Some(sh) = read_be_u32(val, 0) {
                        cur.reg_shift = (sh as u8).min(4);
                    }
                } else if prop_name == b"bus-range" && val.len() >= 8 {
                    if let (Some(bs), Some(be)) = (read_be_u32(val, 0), read_be_u32(val, 4)) {
                        let start = bs.min(255) as u8;
                        let end = be.min(255) as u8;
                        cur.bus_start = start;
                        cur.bus_end = end.max(start);
                    }
                } else if prop_name == b"interrupt-map-mask" && val.len() >= 4 {
                    if let Some(hi_mask) = read_be_u32(val, 0) {
                        cur.pci_irq_mask_bdf = ((hi_mask >> 8) & 0xFFFF) as u16;
                    }
                } else if prop_name == b"interrupt-map" && cur.kind == NodeKind::PciHostEcam {
                    parse_pci_interrupt_map(val, cur.pci_irq_mask_bdf);
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }

    if dtb_cpu_cnt > 0 {
        out.cpu_count = dtb_cpu_cnt;
        for (idx, val) in dtb_mpidrs.iter().enumerate().take(dtb_cpu_cnt as usize) {
            DTB_CPU_MPIDRS[idx].store(*val, Ordering::Release);
        }
    }

    if out.pl011_phys != 0
        || out.gicd_phys != 0
        || out.gicr_phys != 0
        || out.gicc_phys != 0
        || out.pcie_ecam_phys != 0
        || dtb_cpu_cnt > 0
    {
        out.source = DiscoverySource::Dtb;
        Some(out)
    } else {
        None
    }
}

/// Parses ACPI `MADT` (`APIC`) for GICv2/v3 MMIO bases and `SPCR` for PL011/16550 UART base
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
    let mut acpi_cpu_cnt = 0u32;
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
                        if rec.len() >= 76 {
                            let flags = read_le_u32(rec, 12).unwrap_or(1);
                            if (flags & 1) != 0 && (acpi_cpu_cnt as usize) < MAX_DTB_CPUS {
                                if let Some(mpidr) = read_le_u64(rec, 68) {
                                    if DTB_CPU_COUNT.load(Ordering::Acquire) <= 1 {
                                        DTB_CPU_MPIDRS[acpi_cpu_cnt as usize]
                                            .store(mpidr, Ordering::Release);
                                    }
                                    acpi_cpu_cnt += 1;
                                }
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
            // SPCR InterfaceType at byte 36 (0/1/5/18 = 16550 MMIO, 3/13/14 = PL011/SBSA).
            let iface_type = tbl[36];
            let addr_space = tbl[40];
            let access_size = tbl[43];
            if addr_space == 0 {
                if let Some(uart_base) = read_le_u64(tbl, 44) {
                    if out.pl011_phys == 0 && uart_base != 0 {
                        out.pl011_phys = uart_base;
                        out.uart_is_ns16550 = matches!(iface_type, 0 | 1 | 5 | 18);
                        out.uart_reg_shift = if out.uart_is_ns16550 && access_size == 3 {
                            2
                        } else {
                            0
                        };
                    }
                }
            }
            let _ = read_le_u16(tbl, 36);
        } else if sig == b"FACP" && tbl.len() >= 131 {
            // FADT ARM Boot Arch Flags at byte offset 129: bit 0 = PSCI_COMPLIANT, bit 1 = PSCI_USE_HVC.
            if let Some(arm_flags) = read_le_u16(tbl, 129) {
                if (arm_flags & 1) != 0 {
                    out.psci_is_smc = (arm_flags & (1 << 1)) == 0;
                }
            }
        }
    }

    if acpi_cpu_cnt > 1 {
        out.cpu_count = acpi_cpu_cnt;
    }

    if out.pl011_phys != 0 || out.gicd_phys != 0 || out.gicr_phys != 0 || out.gicc_phys != 0 {
        out.source = DiscoverySource::Acpi;
        Some(out)
    } else {
        None
    }
}

/// Discovers ARM64 UART, GICv2/v3, CPU topology, PSCI conduit, and `pci-host-ecam-generic`
/// MMIO bases dynamically from DTB first, filling any missing fields from ACPI `MADT`/`SPCR`,
/// and falling back to QEMU `virt` addresses only when neither firmware table provides a base.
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
            out.uart_is_ns16550 = a.uart_is_ns16550;
            out.uart_reg_shift = a.uart_reg_shift;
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
        if out.cpu_count <= 1 && a.cpu_count > 1 {
            out.cpu_count = a.cpu_count;
        }
        if !out.psci_is_smc && a.psci_is_smc {
            out.psci_is_smc = true;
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
        out.uart_is_ns16550 = false;
        out.uart_reg_shift = 0;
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

    DTB_CPU_COUNT.store(out.cpu_count.max(1), Ordering::Release);
    DTB_PSCI_IS_SMC.store(out.psci_is_smc, Ordering::Release);
    if out.pcie_ecam_phys != 0 {
        DTB_ECAM_START_BUS.store(out.pcie_start_bus, Ordering::Release);
        DTB_ECAM_END_BUS.store(out.pcie_end_bus, Ordering::Release);
        DTB_ECAM_PHYS.store(out.pcie_ecam_phys, Ordering::Release);
    }
    out
}
