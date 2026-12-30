//! ABANTO-FORGE Host Developer SDK CLI (`abanto-forge`)
//!
//! Standalone host CLI allowing third-party developers to scaffold, compile,
//! post-quantum seal, verify, and install `#![no_std]` / freestanding zero-heap
//! `.aep` (`AEP8` v2) apps and `.adm` (`ADM8` v2) drivers without the kernel tree.
//!
//! Commands:
//!   abanto-forge new <name> --lang <rust|c|zig> --kind <os|gui|cli|app|drv>
//!   abanto-forge build <project_dir> [--install-img <path/to/abanto.img>] [--seal|--no-seal] [--id <n>] [--vid <hex>] [--did <hex>] [--out <path>]
//!   abanto-forge verify <artifact.aep|artifact.adm|artifact.aos|artifact.aui>

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

const ABANTO_BIN_VERSION: u16 = 0x0800;
const MAGIC_ADM8: [u8; 4] = *b"ADM8";
const MAGIC_AEP8: [u8; 4] = *b"AEP8";
const MAGIC_AOS8: [u8; 4] = *b"AOS8";
const MAGIC_AUI8: [u8; 4] = *b"AUI8";
const MAGIC_FATK: [u8; 4] = *b"FATK";
const MAGIC_FATM: [u8; 4] = *b"FATM";
const ABANTO_FAT_VERSION: u32 = 1;
const ABANTO_FAT_HEADER_SIZE: usize = 64;
const MODULE_TYPE_OS: u16 = 2;
const MODULE_TYPE_GUI: u16 = 3;
const ABANTO_OS_BASE_VA: u64 = 0x0000_0000_0040_0000;
const ASUTRA_GUI_BASE_VA: u64 = 0x0000_0000_0080_0000;
const ADM_MODULE_BASE_VA: u64 = 0x0000_0000_0200_0000;
const AEP_APP_BASE_VA: u64 = 0x0000_0000_0300_0000;
const ABANTO_WX_TRAILER_MAGIC: [u8; 4] = *b"ABWX";
const ABANTO_WX_TRAILER_VERSION: u16 = 1;
const ABANTO_ARCH_LEGACY_X64: u16 = 0;
const ABANTO_ARCH_X86_64: u16 = 1;
const ABANTO_ARCH_AARCH64: u16 = 2;
const ABANTO_ARCH_UNIVERSAL: u16 = 0xFFFF;
const MAGIC_AUIR: [u8; 4] = *b"AUIR";
const ABANTO_UIR_VERSION: u16 = 1;
const ABANTO_UIR_HEADER_SIZE: usize = 64;
const UIR_MAX_INSNS: usize = 65_536;
const UIR_MAX_MEM_BYTES: u64 = 64 * 1024 * 1024;
const UIR_CAP_SYSCALL: u32 = 1 << 0;
const UIR_CAP_MMIO: u32 = 1 << 1;
const UIR_CAP_DMA: u32 = 1 << 2;
const UIR_CAP_IRQ: u32 = 1 << 3;
const UIR_CAP_GRANT: u32 = 1 << 4;
const UIR_CAP_IO_PROXY: u32 = 1 << 5;
const UIR_OP_MOV_IMM: u8 = 0x01;
const UIR_OP_RET: u8 = 0x3F;
const ABANTO_ABI_TAG_V83: u32 = 0x0008_0003;
const PAGE_SIZE_4K: u64 = 0x1000;
const AUDIO_RING_VA: u64 = 0x0000_0038_0000_0000;
const AUDIO_RING_MAX_BYTES: usize = 65_536;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum TargetArch {
    X86_64,
    Aarch64,
    Universal,
}

impl TargetArch {
    fn from_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "x64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            "universal" | "uir" | "any" => Some(Self::Universal),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Universal => "universal",
        }
    }

    fn id(self) -> u16 {
        match self {
            Self::X86_64 => ABANTO_ARCH_X86_64,
            Self::Aarch64 => ABANTO_ARCH_AARCH64,
            Self::Universal => ABANTO_ARCH_UNIVERSAL,
        }
    }

    fn c_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-none-elf",
            Self::Aarch64 => "aarch64-unknown-none-elf",
            Self::Universal => "universal-abanto-uir",
        }
    }

    fn zig_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-freestanding-none",
            Self::Aarch64 => "aarch64-freestanding-none",
            Self::Universal => "universal-abanto-uir",
        }
    }

    fn rust_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-none",
            Self::Aarch64 => "aarch64-unknown-none",
            Self::Universal => "universal-abanto-uir",
        }
    }
}

fn format_arch_id(arch_id: u16) -> String {
    match arch_id {
        ABANTO_ARCH_LEGACY_X64 => "legacy-x64(0)".to_string(),
        ABANTO_ARCH_X86_64 => "x86_64(1)".to_string(),
        ABANTO_ARCH_AARCH64 => "aarch64(2)".to_string(),
        ABANTO_ARCH_UNIVERSAL => "universal(0xFFFF)".to_string(),
        other => format!("unknown({other})"),
    }
}

/// Builds the exact 32-byte `AbantoWxTrailer` matching `abanto-abi/src/module_lifecycle.rs`:
/// bytes `24..26` = `target_arch: u16`, `26..28` = `arch_flags: u16`, `28..32` = `ABANTO_ABI_TAG_V83`.
fn build_abwx_trailer(
    text_pages: u32,
    rodata_pages: u32,
    data_pages: u32,
    bss_pages: u32,
    target_arch: TargetArch,
) -> [u8; 32] {
    let mut trailer = [0u8; 32];
    trailer[0..4].copy_from_slice(&ABANTO_WX_TRAILER_MAGIC);
    trailer[4..6].copy_from_slice(&ABANTO_WX_TRAILER_VERSION.to_le_bytes());
    trailer[6..8].copy_from_slice(&0u16.to_le_bytes());
    trailer[8..12].copy_from_slice(&text_pages.to_le_bytes());
    trailer[12..16].copy_from_slice(&rodata_pages.to_le_bytes());
    trailer[16..20].copy_from_slice(&data_pages.to_le_bytes());
    trailer[20..24].copy_from_slice(&bss_pages.to_le_bytes());
    trailer[24..26].copy_from_slice(&target_arch.id().to_le_bytes());
    trailer[26..28].copy_from_slice(&0u16.to_le_bytes());
    trailer[28..32].copy_from_slice(&ABANTO_ABI_TAG_V83.to_le_bytes());
    trailer
}

fn parse_optional_abwx(data: &[u8], payload_end: usize, total_pages: u32, label: &str) -> (String, String, String) {
    if data.len() >= payload_end + 32 && &data[payload_end..payload_end + 4] == &ABANTO_WX_TRAILER_MAGIC {
        let tail = &data[payload_end..payload_end + 32];
        let tr_ver = read_u16_le(tail, 4);
        if tr_ver != ABANTO_WX_TRAILER_VERSION {
            die(&format!("{label} ABWX trailer version mismatch (got {tr_ver}, expected {ABANTO_WX_TRAILER_VERSION})"));
        }
        let text_pages = read_u32_le(tail, 8);
        let rodata_pages = read_u32_le(tail, 12);
        let data_pages = read_u32_le(tail, 16);
        let bss_pages = read_u32_le(tail, 20);
        let sum_pages = text_pages
            .saturating_add(rodata_pages)
            .saturating_add(data_pages)
            .saturating_add(bss_pages);
        if text_pages == 0 {
            die(&format!("Strict W^X violation in {label} ABWX trailer: text_pages == 0"));
        }
        if sum_pages > total_pages {
            die(&format!(
                "W^X segment metadata overflow in {label} ABWX trailer (sum={sum_pages}p > total={total_pages}p)"
            ));
        }
        // Backward compatibility: older AOS8/AUI8 artifacts wrote ABANTO_ABI_TAG_V83 at bytes 24..28.
        let legacy_tag_24 = read_u32_le(tail, 24);
        let (target_arch, abi_tag) = if legacy_tag_24 == ABANTO_ABI_TAG_V83 {
            (ABANTO_ARCH_LEGACY_X64, legacy_tag_24)
        } else {
            let ta = read_u16_le(tail, 24);
            if ta > ABANTO_ARCH_AARCH64 && ta != ABANTO_ARCH_UNIVERSAL {
                die(&format!("Unsupported target_arch {ta} in {label} ABWX trailer (expected 0, 1, 2, or 0xFFFF)"));
            }
            (ta, read_u32_le(tail, 28))
        };
        let abi_str = if abi_tag == ABANTO_ABI_TAG_V83 {
            format!("v8.3(sys=33/34/37/38,AudioRing={AUDIO_RING_VA:#x}/{AUDIO_RING_MAX_BYTES}B)")
        } else {
            format!("tag={abi_tag:#010x}")
        };
        (
            format!("OK(text={text_pages}p,rodata={rodata_pages}p,data={data_pages}p,bss={bss_pages}p)"),
            abi_str,
            format_arch_id(target_arch),
        )
    } else {
        ("WARN(no-abwx-trailer)".to_string(), "v8.0-compat".to_string(), format_arch_id(ABANTO_ARCH_LEGACY_X64))
    }
}

const DEFAULT_APP_AEP_LD: &str = r#"OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(app_main)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000003000000;

    .text ALIGN(0x1000) : {
        *(.text.app_main)
        *(.text.app_close)
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata ALIGN(0x1000) : {
        KEEP(*(.aep_exports))
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);

    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(0x1000) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(0x1000);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
"#;

const DEFAULT_DRIVER_ADM_LD: &str = r#"OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(module_init)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000002000000;

    .text ALIGN(0x1000) : {
        *(.text.module_init)
        *(.text.module_unload)
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata ALIGN(0x1000) : {
        KEEP(*(.adm_exports))
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);

    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(0x1000) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(0x1000);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
"#;

const DEFAULT_OS_AOS_LD: &str = r#"OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000000400000;

    .text ALIGN(0x1000) : {
        *(.text._start)
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata ALIGN(0x1000) : {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);

    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(0x1000) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(0x1000);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
"#;

const DEFAULT_GUI_AUI_LD: &str = r#"OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000000800000;

    .text ALIGN(0x1000) : {
        *(.text._start)
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata ALIGN(0x1000) : {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);

    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(0x1000) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(0x1000);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
"#;

const AEP8_FLAG_PQC_ENCRYPTED: u16 = 0x0100;
const AEP_PQC_MAGIC: [u8; 4] = *b"PQC8";
const AEP_PQC_VERSION: u16 = 2;
const AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;
const AEP_ENV_FLAG_STRIPPED: u32 = 1 << 0;
const AEP_ENV_FLAG_NO_ARCHIVE: u32 = 1 << 1;
const AEP_PQC_ENVELOPE_SIZE: usize = 848;
const AEP_ENV_AUTH_PREFIX_LEN: usize = AEP_PQC_ENVELOPE_SIZE - 32; // 816

const ADM_PQC_MAGIC: [u8; 4] = *b"ADMS";
const ADM_PQC_VERSION: u16 = 2;
const ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;
const ADM_SEC_FLAG_SIGNED: u16 = 1 << 0;
const ADM_SEC_FLAG_SEALED: u16 = 1 << 1;
const ADM_SEC_FLAG_STRIPPED: u16 = 1 << 2;
const ADM_SEC_FLAG_NO_ARCHIVE: u16 = 1 << 3;
const ADM_PQC_ENVELOPE_SIZE: usize = 864;
const ADM_ENV_POLY_PREFIX_LEN: usize = 800;
const ADM_ENV_AUTH_PREFIX_LEN: usize = ADM_PQC_ENVELOPE_SIZE - 32; // 832

const MLKEM_N: usize = 256;
const MLKEM_Q: u16 = 3329;
const MLKEM_CT_BYTES: usize = 768;

const SYSTEM_MLKEM_SEED_A: [u8; 32] = [
    0x41, 0x42, 0x41, 0x4E, 0x54, 0x4F, 0x38, 0x2D,
    0x4D, 0x4C, 0x4B, 0x45, 0x4D, 0x35, 0x31, 0x32,
    0x50, 0x51, 0x43, 0x2D, 0x41, 0x45, 0x50, 0x38,
    0x53, 0x45, 0x45, 0x44, 0x32, 0x34, 0x32, 0x36,
];

const SYSTEM_MLKEM_SECRET_SEED: [u8; 32] = [
    0x9B, 0x37, 0xD1, 0x5E, 0x0A, 0x74, 0xC8, 0x21,
    0x6F, 0xE2, 0x4D, 0x89, 0xB3, 0x16, 0x5C, 0xA0,
    0x77, 0x2E, 0x91, 0xD4, 0x38, 0x62, 0xF5, 0x0C,
    0x85, 0x1A, 0xCE, 0x47, 0x23, 0xB8, 0x69, 0xE0,
];

// ABANTO-AFS24 GPT Partition 2 layout (matches xtask/src/main.rs)
const SECTOR_SIZE: usize = 512;
const AFS24_PART_START_LBA: usize = 133_120;
const AFS_V24_DATA_START_LBA: u64 = 32_768;
const SUPERBLOCK_MIRROR_LBAS: [u64; 3] = [0, 16_384, 32_766];
const DESCRIPTOR_MIRROR_LBAS: [u64; 3] = [32_000, 32_001, 32_767];
const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
const AFS_V24_ETERNITY_HORIZON: u32 = 2426;
const VFS_ROOT_MAGIC: u32 = 0x5646_5324; // "VFS$"
const VFS_DIR_PAGE_MAGIC: u32 = 0x5644_5031; // "VDP1"
const QSE_KEY: [u8; 32] = [0x42u8; 32];

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x000000000000008B, 0x0000000000008089, 0x0000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum Lang {
    Rust,
    C,
    Cpp,
    Zig,
}

impl Lang {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" | "cc" => Some(Self::Cpp),
            "zig" => Some(Self::Zig),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Zig => "zig",
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum PkgKind {
    Os,
    Gui,
    AppGui,
    Cli,
    Drv,
}

impl PkgKind {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "os" | "aos" => Some(Self::Os),
            "gui" | "aui" | "compositor" => Some(Self::Gui),
            "app" | "aep-gui" | "app-gui" => Some(Self::AppGui),
            "cli" => Some(Self::Cli),
            "drv" | "driver" | "adm" => Some(Self::Drv),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Os => "os",
            Self::Gui => "gui",
            Self::AppGui => "aep-gui",
            Self::Cli => "cli",
            Self::Drv => "drv",
        }
    }

    fn is_driver(self) -> bool {
        self == Self::Drv
    }

    fn is_system_module(self) -> bool {
        matches!(self, Self::Os | Self::Gui)
    }

    fn ext(self) -> &'static str {
        match self {
            Self::Os => "aos",
            Self::Gui => "aui",
            Self::Drv => "adm",
            Self::AppGui | Self::Cli => "aep",
        }
    }

    fn linker_script(self) -> &'static str {
        match self {
            Self::Os => "os-aos.ld",
            Self::Gui => "gui-aui.ld",
            Self::Drv => "driver-adm.ld",
            Self::AppGui | Self::Cli => "app-aep.ld",
        }
    }

    fn repo_linker_fallback(self) -> &'static str {
        match self {
            Self::Os => "crates/abanto-os/user-os.ld",
            Self::Gui => "crates/asutra-gui/user-gui.ld",
            Self::Drv => "crates/sample-audio-driver/driver-adm.ld",
            Self::AppGui | Self::Cli => "crates/sample-videoplayer-app/app-aep.ld",
        }
    }

    fn role_label(self) -> &'static str {
        match self {
            Self::Os => ".aos OS shell",
            Self::Gui => ".aui desktop compositor",
            Self::Drv => ".adm driver",
            Self::AppGui | Self::Cli => ".aep app",
        }
    }
}

#[derive(Clone, Debug)]
struct ProjectMeta {
    name: String,
    lang: Lang,
    kind: PkgKind,
    arch: TargetArch,
    id: u16,
    rev: u16,
    pci_vendor: u16,
    pci_device: u16,
    seal: bool,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        exit(1);
    }

    match args[0].as_str() {
        "new" => cmd_new(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "pack-fat-kernel" => cmd_pack_fat_kernel(&args[1..]),
        "pack-fat-module" => cmd_pack_fat_module(&args[1..]),
        "pack-universal" => cmd_pack_universal(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "-h" | "--help" | "help" => print_usage(),
        other => {
            eprintln!("[abanto-forge] Unknown command: {other}");
            print_usage();
            exit(1);
        }
    }
}

fn print_usage() {
    println!(
        "abanto-forge 8.0 - ABANTO Standalone Developer SDK CLI\n\
         \n\
         Usage:\n\
           abanto-forge new <name> --lang <rust|c|zig> --kind <os|gui|cli|app|drv>\n\
           abanto-forge build <project_dir> [--arch <x86_64|aarch64|universal>] [--universal] [--install-img <path/to/abanto.img>] [--seal|--no-seal] [--id <n>] [--vid <hex>] [--did <hex>] [--out <path>]\n\
           abanto-forge pack-fat-kernel --x86-kernel <path> --arm64-kernel <path> --out <abanto-kernel.akb>\n\
           abanto-forge pack-fat-module --x86-mod <path> --arm64-mod <path> --out <module.aos|.aui|.adm|.aep>\n\
           abanto-forge pack-universal --kind <aos|aui|adm|aep> [--in <module.uir>] [--id <n>] [--rev <n>] [--vid <hex>] [--did <hex>] --out <module.aos|.aui|.adm|.aep>\n\
           abanto-forge verify <artifact.akb|artifact.aep|artifact.adm|artifact.aos|artifact.aui|artifact.uir>\n\
         \n\
         Environment:\n\
           ABANTO_SDK_HOME  Optional path to unpacked abanto-sdk-kit directory"
    );
}

fn die(msg: &str) -> ! {
    eprintln!("[abanto-forge] ERROR: {msg}");
    exit(1);
}

fn parse_hex_u16(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let s = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u16::from_str_radix(s, 16).ok()
}

fn validate_project_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 48 {
        return Err("Project name must be 1..=48 characters".into());
    }
    if name == "." || name == ".." {
        return Err("Invalid project name".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("Project name must use only ASCII letters, digits, '_' or '-'".into());
    }
    Ok(())
}

fn resolve_sdk_root() -> Option<PathBuf> {
    if let Ok(env_home) = env::var("ABANTO_SDK_HOME") {
        let p = PathBuf::from(env_home);
        if p.join("include").is_dir() || p.join("linker").is_dir() || p.join("lib").is_dir() {
            return Some(p);
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(bin_dir) = exe.parent() {
            if let Some(parent) = bin_dir.parent() {
                if parent.join("include").is_dir() || parent.join("linker").is_dir() {
                    return Some(parent.to_path_buf());
                }
            }
        }
    }
    // Fallback: running directly inside the abanto-kernel-v8.0 repo during development
    let cwd = env::current_dir().ok()?;
    let sdk_inc = cwd.join("crates/abanto-sdk/include");
    if sdk_inc.is_dir() {
        return Some(cwd);
    }
    None
}

fn copy_sdk_asset(dst: &Path, candidates: &[PathBuf]) -> bool {
    for src in candidates {
        if src.is_file() {
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::copy(src, dst).is_ok() {
                return true;
            }
        }
    }
    false
}

fn copy_sdk_files_into_project(proj: &Path, sdk_root: &Path) {
    let inc = proj.join("include");
    let lnk = proj.join("linker");
    let lib = proj.join("lib");
    let _ = fs::create_dir_all(&inc);
    let _ = fs::create_dir_all(&lnk);
    let _ = fs::create_dir_all(&lib);

    let ok_sdk_h = copy_sdk_asset(
        &inc.join("abanto_sdk.h"),
        &[
            sdk_root.join("include/abanto_sdk.h"),
            sdk_root.join("crates/abanto-sdk/include/abanto_sdk.h"),
        ],
    );
    let ok_drv_h = copy_sdk_asset(
        &inc.join("abanto_drv.h"),
        &[
            sdk_root.join("include/abanto_drv.h"),
            sdk_root.join("crates/abanto-sdk/include/abanto_drv.h"),
        ],
    );
    let mut ok_app_ld = copy_sdk_asset(
        &lnk.join("app-aep.ld"),
        &[
            sdk_root.join("linker/app-aep.ld"),
            sdk_root.join("crates/sample-videoplayer-app/app-aep.ld"),
        ],
    );
    if !ok_app_ld {
        ok_app_ld = fs::write(lnk.join("app-aep.ld"), DEFAULT_APP_AEP_LD).is_ok();
    }
    let mut ok_drv_ld = copy_sdk_asset(
        &lnk.join("driver-adm.ld"),
        &[
            sdk_root.join("linker/driver-adm.ld"),
            sdk_root.join("crates/sample-audio-driver/driver-adm.ld"),
        ],
    );
    if !ok_drv_ld {
        ok_drv_ld = fs::write(lnk.join("driver-adm.ld"), DEFAULT_DRIVER_ADM_LD).is_ok();
    }
    let mut ok_os_ld = copy_sdk_asset(
        &lnk.join("os-aos.ld"),
        &[
            sdk_root.join("linker/os-aos.ld"),
            sdk_root.join("crates/abanto-os/user-os.ld"),
        ],
    );
    if !ok_os_ld {
        ok_os_ld = fs::write(lnk.join("os-aos.ld"), DEFAULT_OS_AOS_LD).is_ok();
    }
    let mut ok_gui_ld = copy_sdk_asset(
        &lnk.join("gui-aui.ld"),
        &[
            sdk_root.join("linker/gui-aui.ld"),
            sdk_root.join("crates/asutra-gui/user-gui.ld"),
        ],
    );
    if !ok_gui_ld {
        ok_gui_ld = fs::write(lnk.join("gui-aui.ld"), DEFAULT_GUI_AUI_LD).is_ok();
    }
    let ok_lib = copy_sdk_asset(
        &lib.join("libabanto_sdk.a"),
        &[
            sdk_root.join("lib/libabanto_sdk.a"),
            sdk_root.join("target/x86_64-unknown-none/release/libabanto_sdk.a"),
        ],
    );

    if ok_sdk_h && ok_drv_h && ok_app_ld && ok_drv_ld && ok_os_ld && ok_gui_ld {
        println!("[abanto-forge] Copied headers and linker scripts from {}", sdk_root.display());
    } else {
        eprintln!(
            "[abanto-forge] WARN: Some SDK files were not found under {} (sdk.h={ok_sdk_h}, drv.h={ok_drv_h}, app.ld={ok_app_ld}, drv.ld={ok_drv_ld}, os.ld={ok_os_ld}, gui.ld={ok_gui_ld})",
            sdk_root.display()
        );
    }
    if ok_lib {
        println!("[abanto-forge] Copied lib/libabanto_sdk.a");
    } else {
        eprintln!("[abanto-forge] WARN: libabanto_sdk.a not found under {} (set ABANTO_SDK_HOME or run cargo xtask export-sdk).", sdk_root.display());
    }
}

fn cmd_new(args: &[String]) {
    let mut name: Option<String> = None;
    let mut lang: Option<Lang> = None;
    let mut kind: Option<PkgKind> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--lang" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --lang"));
            lang = Some(Lang::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --lang '{v}' (expected rust|c|zig)"))));
        } else if let Some(v) = a.strip_prefix("--lang=") {
            lang = Some(Lang::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --lang '{v}' (expected rust|c|zig)"))));
        } else if a == "--kind" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --kind"));
            kind = Some(PkgKind::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --kind '{v}' (expected os|gui|cli|app|drv)"))));
        } else if let Some(v) = a.strip_prefix("--kind=") {
            kind = Some(PkgKind::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --kind '{v}' (expected os|gui|cli|app|drv)"))));
        } else if a.starts_with('-') {
            die(&format!("Unknown flag for 'new': {a}"));
        } else if name.is_none() {
            name = Some(a.to_string());
        } else {
            die(&format!("Unexpected positional argument: {a}"));
        }
        i += 1;
    }

    let proj_name = name.unwrap_or_else(|| die("Usage: abanto-forge new <name> --lang <rust|c|zig> --kind <os|gui|cli|app|drv>"));
    if let Err(e) = validate_project_name(&proj_name) {
        die(&e);
    }
    let lang = lang.unwrap_or(Lang::C);
    if lang == Lang::Cpp {
        die("Use --lang c for scaffolding C/C++ projects (you may rename src/main.c to src/main.cpp).");
    }
    let kind = kind.unwrap_or(PkgKind::Cli);

    let proj_dir = PathBuf::from(&proj_name);
    if proj_dir.exists() {
        die(&format!("Directory '{}' already exists", proj_dir.display()));
    }

    let src_dir = proj_dir.join("src");
    let cargo_cfg_dir = proj_dir.join(".cargo");
    fs::create_dir_all(&src_dir).unwrap_or_else(|e| die(&format!("Failed to create {}: {e}", src_dir.display())));
    fs::create_dir_all(&cargo_cfg_dir).unwrap_or_else(|e| die(&format!("Failed to create {}: {e}", cargo_cfg_dir.display())));

    // 1. Project manifest
    let manifest = format!(
        "# ABANTO-FORGE standalone zero-heap project manifest\n\
         name = \"{proj_name}\"\n\
         lang = \"{}\"\n\
         kind = \"{}\"\n\
         id = 0\n\
         rev = 1\n\
         pci_vendor = \"0x8086\"\n\
         pci_device = \"0x100E\"\n\
         seal = true\n",
        lang.as_str(),
        kind.as_str()
    );
    fs::write(proj_dir.join("abanto-forge.toml"), manifest)
        .unwrap_or_else(|e| die(&format!("Failed to write abanto-forge.toml: {e}")));

    // 2. IDE IntelliSense configs (.cargo/config.toml + compile_flags.txt)
    let linker_rel = format!("linker/{}", kind.linker_script());
    let cargo_config = format!(
        "[build]\n\
         target = \"x86_64-unknown-none\"\n\
         \n\
         [target.x86_64-unknown-none]\n\
         rustflags = [\"-C\", \"link-arg=-T{linker_rel}\", \"-C\", \"no-redzone=yes\", \"-C\", \"target-feature=-mmx,-sse,-sse2,+soft-float\"]\n"
    );
    fs::write(cargo_cfg_dir.join("config.toml"), cargo_config)
        .unwrap_or_else(|e| die(&format!("Failed to write .cargo/config.toml: {e}")));

    let compile_flags = "\
-target\n\
x86_64-unknown-none-elf\n\
-ffreestanding\n\
-fno-stack-protector\n\
-mno-red-zone\n\
-nostdlib\n\
-I./include\n";
    fs::write(proj_dir.join("compile_flags.txt"), compile_flags)
        .unwrap_or_else(|e| die(&format!("Failed to write compile_flags.txt: {e}")));

    // 3. Copy SDK headers, linker scripts, and staticlib if SDK root is located
    if let Some(sdk_root) = resolve_sdk_root() {
        copy_sdk_files_into_project(&proj_dir, &sdk_root);
    } else {
        eprintln!(
            "[abanto-forge] WARN: ABANTO_SDK_HOME not set; writing embedded strict W^X ALIGN(0x1000) linker scripts."
        );
        let lnk = proj_dir.join("linker");
        let _ = fs::create_dir_all(&lnk);
        fs::write(lnk.join("app-aep.ld"), DEFAULT_APP_AEP_LD)
            .unwrap_or_else(|e| die(&format!("Failed to write linker/app-aep.ld: {e}")));
        fs::write(lnk.join("driver-adm.ld"), DEFAULT_DRIVER_ADM_LD)
            .unwrap_or_else(|e| die(&format!("Failed to write linker/driver-adm.ld: {e}")));
        fs::write(lnk.join("os-aos.ld"), DEFAULT_OS_AOS_LD)
            .unwrap_or_else(|e| die(&format!("Failed to write linker/os-aos.ld: {e}")));
        fs::write(lnk.join("gui-aui.ld"), DEFAULT_GUI_AUI_LD)
            .unwrap_or_else(|e| die(&format!("Failed to write linker/gui-aui.ld: {e}")));
    }

    // 4. Write starter source templates (100% #![no_std] / freestanding, strictly zero-heap)
    match lang {
        Lang::Rust => {
            let crate_ident = proj_name.replace('-', "_");
            let cargo_toml = format!(
                "[package]\n\
                 name = \"{proj_name}\"\n\
                 version = \"0.1.0\"\n\
                 edition = \"2021\"\n\
                 \n\
                 [lib]\n\
                 name = \"{crate_ident}\"\n\
                 path = \"src/main.rs\"\n\
                 crate-type = [\"staticlib\"]\n\
                 \n\
                 [profile.release]\n\
                 panic = \"abort\"\n\
                 opt-level = 2\n\
                 lto = false\n"
            );
            fs::write(proj_dir.join("Cargo.toml"), cargo_toml)
                .unwrap_or_else(|e| die(&format!("Failed to write Cargo.toml: {e}")));
            let rs_src = generate_rust_template(&proj_name, kind);
            fs::write(src_dir.join("main.rs"), rs_src)
                .unwrap_or_else(|e| die(&format!("Failed to write src/main.rs: {e}")));
        }
        Lang::C | Lang::Cpp => {
            let c_src = generate_c_template(&proj_name, kind);
            fs::write(src_dir.join("main.c"), c_src)
                .unwrap_or_else(|e| die(&format!("Failed to write src/main.c: {e}")));
        }
        Lang::Zig => {
            let zig_src = generate_zig_template(&proj_name, kind);
            fs::write(src_dir.join("main.zig"), zig_src)
                .unwrap_or_else(|e| die(&format!("Failed to write src/main.zig: {e}")));
        }
    }

    println!(
        "[abanto-forge] Created {} project '{}' (lang={}, kind={}, zero-heap, ABI=v8.3)",
        kind.role_label(),
        proj_name,
        lang.as_str(),
        kind.as_str()
    );
    println!("[abanto-forge] Next: abanto-forge build {proj_name}");
}

fn generate_rust_template(name: &str, kind: PkgKind) -> String {
    let svc_name = name.replace('-', "_");
    match kind {
        PkgKind::Os | PkgKind::Gui => {
            let (kind_banner, role_const, base_hex) = if kind == PkgKind::Os {
                ("Custom OS Shell (.aos / AOS8)", "1u32", "0x0040_0000")
            } else {
                ("Custom Desktop Compositor (.aui / AUI8)", "2u32", "0x0080_0000")
            };
            format!(
                "//! {name} - ABANTO Zero-Heap #![no_std] {kind_banner}\n\
                 //! Base VA: {base_hex} | Kernel ABI v8.3 (Syscall 33/34/37/38)\n\
                 \n\
                 #![no_std]\n\
                 #![no_main]\n\
                 \n\
                 use core::arch::asm;\n\
                 use core::panic::PanicInfo;\n\
                 use core::sync::atomic::{{AtomicU32, AtomicU64, Ordering}};\n\
                 \n\
                 const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
                 const EXPECTED_ROLE: u32 = {role_const};\n\
                 const SYS_MMAP: u64 = 33;\n\
                 const SYS_MUNMAP: u64 = 34;\n\
                 const SYS_AUDIO_SUBMIT: u64 = 37;\n\
                 const SYS_LOOKUP_SERVICE: u64 = 38;\n\
                 const SYS_EXIT_DOMAIN: u64 = 60;\n\
                 const PROT_READ: u64 = 0x1;\n\
                 const PROT_WRITE: u64 = 0x2;\n\
                 const MAP_PRIVATE: u64 = 0x02;\n\
                 const MAP_ANONYMOUS: u64 = 0x20;\n\
                 const CAP_KIND_GPU_RING: u32 = 3;\n\
                 const CAP_KIND_AUDIO_PCM_RING: u32 = 19;\n\
                 const AUDIO_RING_VA: u64 = 0x0000_0038_0000_0000;\n\
                 const AUDIO_RING_MAGIC: u32 = 0x4455_4141;\n\
                 const ASUTRA_RING_MAGIC: u64 = 0x474E_5241_5453_5541;\n\
                 const ASUTRA_RING_CAPACITY: usize = 256;\n\
                 const ASUTRA_OP_CLEAR_SCANOUT: u32 = 1;\n\
                 const ASUTRA_OP_PRESENT_FLIP: u32 = 6;\n\
                 \n\
                 #[repr(C)]\n\
                 #[derive(Copy, Clone)]\n\
                 pub struct CapabilityToken {{\n\
                     pub handle: u64,\n\
                     pub kind: u32,\n\
                     pub _pad: u32,\n\
                     pub rights: u64,\n\
                     pub base_vaddr: u64,\n\
                     pub byte_len: u64,\n\
                     pub kernel_seal: u64,\n\
                 }}\n\
                 \n\
                 #[repr(C)]\n\
                 #[derive(Copy, Clone)]\n\
                 pub struct HardwareInventoryHeader {{\n\
                     pub total_usable_ram_bytes: u64,\n\
                     pub acpi_rsdp_phys: u64,\n\
                     pub pci_device_count: u32,\n\
                     pub nvme_controller_count: u32,\n\
                     pub gpu_controller_count: u32,\n\
                     pub xhci_controller_count: u32,\n\
                     pub nic_controller_count: u32,\n\
                     pub online_cpu_count: u32,\n\
                     pub gop_width: u32,\n\
                     pub gop_height: u32,\n\
                     pub gop_pitch: u32,\n\
                     pub gop_bpp: u32,\n\
                 }}\n\
                 \n\
                 #[repr(C, align(4096))]\n\
                 pub struct BootHandoffBlock {{\n\
                     pub abi_magic: u64,\n\
                     pub abi_major: u16,\n\
                     pub abi_minor: u16,\n\
                     pub role: u32,\n\
                     pub domain_id: u64,\n\
                     pub capability_count: u32,\n\
                     pub _pad: u32,\n\
                     pub hardware: HardwareInventoryHeader,\n\
                     pub capabilities: [CapabilityToken; 16],\n\
                 }}\n\
                 \n\
                 #[repr(C, align(64))]\n\
                 #[derive(Copy, Clone)]\n\
                 pub struct AsutraGpuCommand {{\n\
                     pub opcode: u32,\n\
                     pub flags: u32,\n\
                     pub x: i32,\n\
                     pub y: i32,\n\
                     pub width: u32,\n\
                     pub height: u32,\n\
                     pub primary_color: u32,\n\
                     pub secondary_color: u32,\n\
                     pub shader_slot: u32,\n\
                     pub payload_len: u32,\n\
                     pub corner_radius: u16,\n\
                     pub alpha: u8,\n\
                     pub glow_intensity: u8,\n\
                     pub fence_value: u64,\n\
                     pub payload: [u8; 92],\n\
                 }}\n\
                 \n\
                 #[repr(C, align(64))]\n\
                 pub struct RingCursor {{\n\
                     pub value: AtomicU32,\n\
                     pub _pad: [u8; 60],\n\
                 }}\n\
                 \n\
                 #[repr(C, align(4096))]\n\
                 pub struct AsutraCommandRing {{\n\
                     pub magic: u64,\n\
                     pub version: u32,\n\
                     pub capacity: u32,\n\
                     pub scanout_width: u32,\n\
                     pub scanout_height: u32,\n\
                     pub scanout_pitch: u32,\n\
                     pub scanout_bpp: u32,\n\
                     pub completed_fence: AtomicU64,\n\
                     pub dropped_packets: AtomicU64,\n\
                     pub _hdr_pad: [u8; 16],\n\
                     pub tail: RingCursor,\n\
                     pub head: RingCursor,\n\
                     pub slots: [AsutraGpuCommand; ASUTRA_RING_CAPACITY],\n\
                 }}\n\
                 \n\
                 #[repr(C, align(4096))]\n\
                 pub struct AsutraAudioRing {{\n\
                     pub magic: u32,\n\
                     pub version: u16,\n\
                     pub channels: u16,\n\
                     pub sample_rate: u32,\n\
                     pub format: u16,\n\
                     pub flags: u16,\n\
                     pub data_bytes: u32,\n\
                     pub _pad0: u32,\n\
                     pub write_pos: u32,\n\
                     pub read_pos: u32,\n\
                     pub submitted_frames: u64,\n\
                     pub consumed_frames: u64,\n\
                     pub _hdr_pad: [u8; 16],\n\
                     pub samples: [u8; 65472],\n\
                 }}\n\
                 \n\
                 #[repr(C)]\n\
                 #[derive(Copy, Clone)]\n\
                 pub struct ServiceLookupResult {{\n\
                     pub service_id: u16,\n\
                     pub reserved: u16,\n\
                     pub flags: u32,\n\
                     pub ipc_cap_handle: u64,\n\
                     pub ipc_cap_tag: u64,\n\
                 }}\n\
                 \n\
                 #[inline(always)]\n\
                 unsafe fn syscall4(num: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {{\n\
                     let ret: i64;\n\
                     asm!(\n\
                         \"syscall\",\n\
                         inlateout(\"rax\") num as i64 => ret,\n\
                         in(\"rdi\") a0,\n\
                         in(\"rsi\") a1,\n\
                         in(\"rdx\") a2,\n\
                         in(\"r10\") a3,\n\
                         lateout(\"rcx\") _,\n\
                         lateout(\"r11\") _,\n\
                         options(nostack)\n\
                     );\n\
                     ret\n\
                 }}\n\
                 \n\
                 #[inline]\n\
                 unsafe fn sys_mmap_v83(addr_hint: u64, len: u64, prot: u64, flags: u64) -> i64 {{\n\
                     syscall4(SYS_MMAP, addr_hint, len, prot, flags)\n\
                 }}\n\
                 \n\
                 #[inline]\n\
                 unsafe fn sys_munmap_v83(addr: u64, len: u64) -> i64 {{\n\
                     syscall4(SYS_MUNMAP, addr, len, 0, 0)\n\
                 }}\n\
                 \n\
                 #[inline]\n\
                 unsafe fn sys_audio_submit(audio_cap: u64, frames: u64, flags: u64) -> i64 {{\n\
                     syscall4(SYS_AUDIO_SUBMIT, audio_cap, frames, flags, 0)\n\
                 }}\n\
                 \n\
                 #[inline]\n\
                 unsafe fn sys_lookup_service(name: &[u8], out: &mut ServiceLookupResult) -> i64 {{\n\
                     syscall4(SYS_LOOKUP_SERVICE, name.as_ptr() as u64, name.len() as u64, out as *mut _ as u64, 0)\n\
                 }}\n\
                 \n\
                 #[panic_handler]\n\
                 fn panic(_info: &PanicInfo) -> ! {{\n\
                     loop {{\n\
                         core::hint::spin_loop();\n\
                     }}\n\
                 }}\n\
                 \n\
                 static WEB_ENGINE_SVC: &[u8] = b\"abanto.web_engine\";\n\
                 \n\
                 #[no_mangle]\n\
                 #[link_section = \".text._start\"]\n\
                 pub extern \"C\" fn _start(handoff: *const BootHandoffBlock) -> ! {{\n\
                     if !handoff.is_null() {{\n\
                         unsafe {{\n\
                             let bh = &*handoff;\n\
                             if bh.abi_magic == ABANTO_ABI_MAGIC && bh.role != 0 {{\n\
                                 let _is_expected = bh.role == EXPECTED_ROLE;\n\
                                 let mut gpu_ring_va: u64 = 0;\n\
                                 let mut audio_cap: u64 = 0;\n\
                                 let count = (bh.capability_count as usize).min(16);\n\
                                 let mut idx = 0usize;\n\
                                 while idx < count {{\n\
                                     let cap = bh.capabilities[idx];\n\
                                     if cap.kind == CAP_KIND_GPU_RING && cap.base_vaddr != 0 {{\n\
                                         gpu_ring_va = cap.base_vaddr;\n\
                                     }} else if cap.kind == CAP_KIND_AUDIO_PCM_RING && cap.handle != 0 {{\n\
                                         audio_cap = cap.handle;\n\
                                     }}\n\
                                     idx += 1;\n\
                                 }}\n\
                                 // Present initial clear frame on AsutraCommandRing if granted.\n\
                                 if gpu_ring_va != 0 {{\n\
                                     let ring = &*(gpu_ring_va as *const AsutraCommandRing);\n\
                                     if ring.magic == ASUTRA_RING_MAGIC {{\n\
                                         let tail = ring.tail.value.load(Ordering::Relaxed);\n\
                                         let mut clear_cmd = core::mem::zeroed::<AsutraGpuCommand>();\n\
                                         clear_cmd.opcode = ASUTRA_OP_CLEAR_SCANOUT;\n\
                                         clear_cmd.primary_color = 0xFF0A_1628;\n\
                                         let slot0 = ring.slots.as_ptr().add((tail as usize) & 255) as *mut AsutraGpuCommand;\n\
                                         core::ptr::write_volatile(slot0, clear_cmd);\n\
                                         let mut flip_cmd = core::mem::zeroed::<AsutraGpuCommand>();\n\
                                         flip_cmd.opcode = ASUTRA_OP_PRESENT_FLIP;\n\
                                         flip_cmd.fence_value = 1;\n\
                                         let slot1 = ring.slots.as_ptr().add((tail.wrapping_add(1) as usize) & 255) as *mut AsutraGpuCommand;\n\
                                         core::ptr::write_volatile(slot1, flip_cmd);\n\
                                         ring.tail.value.store(tail.wrapping_add(2), Ordering::Release);\n\
                                     }}\n\
                                 }}\n\
                                 // Touch ABI v8.3 mmap/munmap arena for compositor/shell scratch state.\n\
                                 let arena = sys_mmap_v83(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);\n\
                                 if arena > 0 {{\n\
                                     let _ = sys_munmap_v83(arena as u64, 4096);\n\
                                 }}\n\
                                 // Probe optional AsutraAudioRing via Syscall 37.\n\
                                 if audio_cap != 0 {{\n\
                                     let aring = &*(AUDIO_RING_VA as *const AsutraAudioRing);\n\
                                     if aring.magic == AUDIO_RING_MAGIC {{\n\
                                         let _ = sys_audio_submit(audio_cap, 0, 0);\n\
                                     }}\n\
                                 }}\n\
                                 // Dynamically discover third-party .adm drivers via Syscall 38 (no hardcoded IDs).\n\
                                 let mut web_svc = ServiceLookupResult {{\n\
                                     service_id: 0,\n\
                                     reserved: 0,\n\
                                     flags: 0,\n\
                                     ipc_cap_handle: 0,\n\
                                     ipc_cap_tag: 0,\n\
                                 }};\n\
                                 let _web_rc = sys_lookup_service(WEB_ENGINE_SVC, &mut web_svc);\n\
                             }}\n\
                         }}\n\
                     }}\n\
                     unsafe {{ let _ = syscall4(SYS_EXIT_DOMAIN, 0, 0, 0, 0); }}\n\
                     loop {{\n\
                         core::hint::spin_loop();\n\
                     }}\n\
                 }}\n"
            )
        }
        PkgKind::Cli => format!(
            "//! {name} - ABANTO Zero-Heap #![no_std] CLI Application (.aep / AEP8 v2)\n\
             \n\
             #![no_std]\n\
             #![no_main]\n\
             \n\
             use core::panic::PanicInfo;\n\
             \n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const VAULT_ACCESS_READ: u32 = 1 << 0;\n\
             const VAULT_ACCESS_WRITE: u32 = 1 << 1;\n\
             const VAULT_ACCESS_FORGE: u32 = 1 << 2;\n\
             \n\
             extern \"C\" {{\n\
                 fn abanto_sdk_bind_app_context(ctx: *const u8) -> i32;\n\
                 fn abanto_service_resolve(name_ptr: *const u8, name_len: usize) -> u32;\n\
                 fn abanto_fs_open(path_ptr: *const u8, path_len: usize, flags: u32) -> i32;\n\
                 fn abanto_fs_write(vault_handle: i32, buf: *const u8, len: usize) -> isize;\n\
                 fn abanto_fs_close(vault_handle: i32) -> i32;\n\
             }}\n\
             \n\
             #[panic_handler]\n\
             fn panic(_info: &PanicInfo) -> ! {{\n\
                 loop {{\n\
                     core::hint::spin_loop();\n\
                 }}\n\
             }}\n\
             \n\
             static STATE_URI: &[u8] = b\"abanto://users/appdata/{svc_name}/state.txt\";\n\
             static STATE_MSG: &[u8] = b\"{svc_name}=ok\\n\";\n\
             static SVC_FS: &[u8] = b\"fs.abantofs\";\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_main\"]\n\
             pub extern \"C\" fn app_main(ctx: *mut u8) -> i64 {{\n\
                 if ctx.is_null() {{\n\
                     return -4;\n\
                 }}\n\
                 let magic = unsafe {{ core::ptr::read_unaligned(ctx as *const u64) }};\n\
                 if magic != ABANTO_ABI_MAGIC {{\n\
                     return -4;\n\
                 }}\n\
                 let rc = unsafe {{ abanto_sdk_bind_app_context(ctx) }};\n\
                 if rc < 0 {{\n\
                     return rc as i64;\n\
                 }}\n\
                 let fs_id = unsafe {{ abanto_service_resolve(SVC_FS.as_ptr(), SVC_FS.len()) }};\n\
                 if fs_id != 0 {{\n\
                     let flags = VAULT_ACCESS_READ | VAULT_ACCESS_WRITE | VAULT_ACCESS_FORGE;\n\
                     let h = unsafe {{ abanto_fs_open(STATE_URI.as_ptr(), STATE_URI.len(), flags) }};\n\
                     if h >= 3 {{\n\
                         let _ = unsafe {{ abanto_fs_write(h, STATE_MSG.as_ptr(), STATE_MSG.len()) }};\n\
                         let _ = unsafe {{ abanto_fs_close(h) }};\n\
                     }}\n\
                 }}\n\
                 0\n\
             }}\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_close\"]\n\
             pub extern \"C\" fn app_close(_ctx: *mut u8) -> i64 {{\n\
                 0\n\
             }}\n"
        ),
        PkgKind::AppGui => format!(
            "//! {name} - ABANTO Zero-Heap #![no_std] ASUTRA-GUI Application (.aep / AEP8 v2)\n\
             \n\
             #![no_std]\n\
             #![no_main]\n\
             \n\
             use core::panic::PanicInfo;\n\
             \n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             \n\
             #[repr(C, align(64))]\n\
             pub struct DoorbellDesc {{\n\
                 pub op: u32,\n\
                 pub flags: u32,\n\
                 pub conduit_slot: i32,\n\
                 pub status: i32,\n\
                 pub data_grant_id: u64,\n\
                 pub offset: u32,\n\
                 pub len: u32,\n\
                 pub bytes_done: u32,\n\
                 pub aux32: u32,\n\
                 pub tag: u64,\n\
                 pub aux0: u64,\n\
                 pub aux1: u64,\n\
             }}\n\
             \n\
             extern \"C\" {{\n\
                 fn abanto_sdk_bind_app_context(ctx: *const u8) -> i32;\n\
                 fn abanto_gui_create_window(title_ptr: *const u8, title_len: usize, w: u32, h: u32) -> i32;\n\
                 fn abanto_gui_draw_rect(win_id: i32, x: i32, y: i32, w: u32, h: u32, argb: u32) -> i32;\n\
                 fn abanto_gui_draw_text(win_id: i32, x: i32, y: i32, text_ptr: *const u8, text_len: usize, argb: u32) -> i32;\n\
                 fn abanto_gui_present(win_id: i32) -> i32;\n\
                 fn abanto_doorbell_push_fastpath(ring_ptr: *const u8, desc: *const DoorbellDesc) -> i32;\n\
             }}\n\
             \n\
             #[inline]\n\
             fn pulse_emit(ring_ptr: *const u8, tag: u64) {{\n\
                 if !ring_ptr.is_null() {{\n\
                     let desc = DoorbellDesc {{\n\
                         op: 0, flags: 0, conduit_slot: 0, status: 0, data_grant_id: 0,\n\
                         offset: 0, len: 0, bytes_done: 0, aux32: 0, tag, aux0: 0, aux1: 0,\n\
                     }};\n\
                     let _ = unsafe {{ abanto_doorbell_push_fastpath(ring_ptr, &desc) }};\n\
                 }}\n\
             }}\n\
             \n\
             #[panic_handler]\n\
             fn panic(_info: &PanicInfo) -> ! {{\n\
                 loop {{\n\
                     core::hint::spin_loop();\n\
                 }}\n\
             }}\n\
             \n\
             static TITLE: &[u8] = b\"{name}\";\n\
             static BANNER: &[u8] = b\"ASUTRA-GUI ZERO-HEAP READY\";\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_main\"]\n\
             pub extern \"C\" fn app_main(ctx: *mut u8) -> i64 {{\n\
                 if ctx.is_null() {{\n\
                     return -4;\n\
                 }}\n\
                 let magic = unsafe {{ core::ptr::read_unaligned(ctx as *const u64) }};\n\
                 if magic != ABANTO_ABI_MAGIC {{\n\
                     return -4;\n\
                 }}\n\
                 let rc = unsafe {{ abanto_sdk_bind_app_context(ctx) }};\n\
                 if rc < 0 {{\n\
                     return rc as i64;\n\
                 }}\n\
                 let win = unsafe {{ abanto_gui_create_window(TITLE.as_ptr(), TITLE.len(), 420, 220) }};\n\
                 if win > 0 {{\n\
                     unsafe {{\n\
                         let _ = abanto_gui_draw_rect(win, 0, 0, 420, 220, 0xFF0A_1628);\n\
                         let _ = abanto_gui_draw_rect(win, 16, 16, 388, 40, 0xFF13_4E8A);\n\
                         let _ = abanto_gui_draw_text(win, 28, 30, BANNER.as_ptr(), BANNER.len(), 0xFFE0_F2FE);\n\
                         let _ = abanto_gui_present(win);\n\
                     }}\n\
                     // AbPulseEmit bounded frame pump\n\
                     let mut frame: u64 = 0;\n\
                     while frame < 4 {{\n\
                         pulse_emit(core::ptr::null(), frame);\n\
                         core::hint::spin_loop();\n\
                         frame += 1;\n\
                     }}\n\
                 }}\n\
                 0\n\
             }}\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_close\"]\n\
             pub extern \"C\" fn app_close(_ctx: *mut u8) -> i64 {{\n\
                 0\n\
             }}\n"
        ),
        PkgKind::Drv => format!(
            "//! {name} - ABANTO Zero-Heap #![no_std] Ring-3 Driver (.adm / ADM8 v2)\n\
             \n\
             #![no_std]\n\
             #![no_main]\n\
             \n\
             use core::panic::PanicInfo;\n\
             \n\
             const ABANTO_DRV_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const ABANTO_DRV_AUTO_ID: u16 = 0;\n\
             const ABANTO_DRV_LOG_INFO: u32 = 0;\n\
             \n\
             extern \"C\" {{\n\
                 fn abanto_drv_bind_context(ctx: *const u8) -> i32;\n\
                 fn abanto_drv_register(name_ptr: *const u8, name_len: usize, requested_id: u16, version: u16, dispatch_fn: u64) -> i32;\n\
                 fn abanto_drv_map_mmio(bar_index: u32, size_bytes: usize, out_vaddr: *mut u64) -> i32;\n\
                 fn abanto_drv_alloc_static_dma(byte_len: usize, align: usize, out_vaddr: *mut u64, out_phys: *mut u64) -> i32;\n\
                 fn abanto_drv_log(level: u32, msg_ptr: *const u8, msg_len: usize) -> i32;\n\
             }}\n\
             \n\
             #[panic_handler]\n\
             fn panic(_info: &PanicInfo) -> ! {{\n\
                 loop {{\n\
                     core::hint::spin_loop();\n\
                 }}\n\
             }}\n\
             \n\
             static DRV_SVC: &[u8] = b\"drv.{svc_name}\";\n\
             static MSG_OK: &[u8] = b\"{name} initialized (ADM8 v2 zero-heap)\";\n\
             static MSG_UNLOAD: &[u8] = b\"{name} unloaded cleanly\";\n\
             \n\
             static mut G_MMIO_VA: u64 = 0;\n\
             static mut G_DMA_VA: u64 = 0;\n\
             static mut G_DMA_PA: u64 = 0;\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.module_init\"]\n\
             pub extern \"C\" fn module_init(ctx: *mut u8) -> i64 {{\n\
                 if ctx.is_null() {{\n\
                     return -4;\n\
                 }}\n\
                 let magic = unsafe {{ core::ptr::read_unaligned(ctx as *const u64) }};\n\
                 if magic != ABANTO_DRV_ABI_MAGIC {{\n\
                     return -4;\n\
                 }}\n\
                 let rc = unsafe {{ abanto_drv_bind_context(ctx) }};\n\
                 if rc < 0 {{\n\
                     return rc as i64;\n\
                 }}\n\
                 let id = unsafe {{ abanto_drv_register(DRV_SVC.as_ptr(), DRV_SVC.len(), ABANTO_DRV_AUTO_ID, 1, 0) }};\n\
                 if id < 0 {{\n\
                     return id as i64;\n\
                 }}\n\
                 let mut mmio_va: u64 = 0;\n\
                 let mut dma_va: u64 = 0;\n\
                 let mut dma_pa: u64 = 0;\n\
                 if unsafe {{ abanto_drv_map_mmio(0, 4096, &mut mmio_va) }} == 0 {{\n\
                     unsafe {{ G_MMIO_VA = mmio_va; }}\n\
                 }}\n\
                 if unsafe {{ abanto_drv_alloc_static_dma(4096, 4096, &mut dma_va, &mut dma_pa) }} == 0 {{\n\
                     unsafe {{\n\
                         G_DMA_VA = dma_va;\n\
                         G_DMA_PA = dma_pa;\n\
                     }}\n\
                 }}\n\
                 unsafe {{ let _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_OK.as_ptr(), MSG_OK.len()); }}\n\
                 0\n\
             }}\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.module_unload\"]\n\
             pub extern \"C\" fn module_unload(_ctx: *mut u8) -> i64 {{\n\
                 unsafe {{\n\
                     let _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD.as_ptr(), MSG_UNLOAD.len());\n\
                     G_MMIO_VA = 0;\n\
                     G_DMA_VA = 0;\n\
                     G_DMA_PA = 0;\n\
                 }}\n\
                 0\n\
             }}\n"
        ),
    }
}

fn generate_c_template(name: &str, kind: PkgKind) -> String {
    let svc_name = name.replace('-', "_");
    match kind {
        PkgKind::Os | PkgKind::Gui => {
            let (kind_banner, role_const, base_hex) = if kind == PkgKind::Os {
                ("Custom OS Shell (.aos / AOS8)", "ABANTO_ROLE_ABANTO_OS", "0x00400000")
            } else {
                ("Custom Desktop Compositor (.aui / AUI8)", "ABANTO_ROLE_ASUTRA_GUI", "0x00800000")
            };
            format!(
                "/* {name} - ABANTO Freestanding Zero-Heap {kind_banner}\n\
                  * Base VA: {base_hex} | Kernel ABI v8.3 (Syscall 33/34/37/38)\n\
                  */\n\
                 #define ABANTO_NO_LIBC_MALLOC_SHIM\n\
                 #include \"abanto_sdk.h\"\n\
                 \n\
                 static const uint8_t SVC_WEB_ENGINE[] = \"abanto.web_engine\";\n\
                 \n\
                 __attribute__((section(\".text._start\"), noreturn))\n\
                 void _start(const BootHandoffBlock *handoff) {{\n\
                     if (handoff != NULL && handoff->abi_magic == ABANTO_ABI_MAGIC) {{\n\
                         (void)(handoff->role == {role_const});\n\
                         uint64_t gpu_ring_va = 0;\n\
                         uint64_t audio_cap = 0;\n\
                         uint32_t count = handoff->capability_count;\n\
                         if (count > ABANTO_MAX_HANDOFF_CAPS) {{\n\
                             count = (uint32_t)ABANTO_MAX_HANDOFF_CAPS;\n\
                         }}\n\
                         for (uint32_t i = 0; i < count; ++i) {{\n\
                             AbantoCapabilityToken cap = handoff->capabilities[i];\n\
                             if (cap.kind == ABANTO_CAP_KIND_GPU_RING && cap.base_vaddr != 0) {{\n\
                                 gpu_ring_va = cap.base_vaddr;\n\
                             }} else if (cap.kind == ABANTO_CAP_KIND_AUDIO_PCM_RING && cap.handle != 0) {{\n\
                                 audio_cap = cap.handle;\n\
                             }}\n\
                         }}\n\
                         /* Present initial frame on AsutraCommandRing if granted. */\n\
                         if (gpu_ring_va != 0) {{\n\
                             AsutraCommandRing *ring = (AsutraCommandRing *)(uintptr_t)gpu_ring_va;\n\
                             if (ring->magic == ASUTRA_RING_MAGIC) {{\n\
                                 uint32_t tail = ring->tail.value;\n\
                                 volatile AsutraGpuCommand *s0 = &ring->slots[tail & 255u];\n\
                                 s0->opcode = ASUTRA_OP_CLEAR_SCANOUT;\n\
                                 s0->primary_color = 0xFF0A1628u;\n\
                                 volatile AsutraGpuCommand *s1 = &ring->slots[(tail + 1u) & 255u];\n\
                                 s1->opcode = ASUTRA_OP_PRESENT_FLIP;\n\
                                 s1->fence_value = 1u;\n\
                                 __atomic_store_n(&ring->tail.value, tail + 2u, __ATOMIC_RELEASE);\n\
                             }}\n\
                         }}\n\
                         /* Verify ABI v8.3 virtual memory syscall pair (Syscall 33/34). */\n\
                         void *scratch = abanto_sys_mmap_v83(\n\
                             NULL,\n\
                             ABANTO_PAGE_SIZE,\n\
                             ABANTO_PROT_READ | ABANTO_PROT_WRITE,\n\
                             ABANTO_MAP_PRIVATE | ABANTO_MAP_ANONYMOUS\n\
                         );\n\
                         if (scratch != NULL) {{\n\
                             (void)abanto_sys_munmap_v83(scratch, ABANTO_PAGE_SIZE);\n\
                         }}\n\
                         /* Probe optional AsutraAudioRing via Syscall 37. */\n\
                         if (audio_cap != 0) {{\n\
                             const AsutraAudioRing *aring = (const AsutraAudioRing *)(uintptr_t)ABANTO_AUDIO_RING_VA;\n\
                             if (aring->magic == ABANTO_AUDIO_RING_MAGIC) {{\n\
                                 (void)abanto_audio_submit(audio_cap, 0, 0);\n\
                             }}\n\
                         }}\n\
                         /* Dynamically discover third-party .adm drivers via Syscall 38 (no hardcoded IDs). */\n\
                         AbantoServiceLookupResult web_svc = {{0, 0, 0, 0, 0}};\n\
                         (void)abanto_lookup_service(SVC_WEB_ENGINE, sizeof(SVC_WEB_ENGINE) - 1, &web_svc);\n\
                     }}\n\
                     (void)abanto_syscall4_raw(ABANTO_SYS_EXIT_DOMAIN, 0, 0, 0, 0);\n\
                     for (;;) {{\n\
                         __asm__ __volatile__(\"pause\");\n\
                     }}\n\
                 }}\n"
            )
        }
        PkgKind::Cli => format!(
            "/* {name} - ABANTO Freestanding Zero-Heap CLI Application (.aep / AEP8 v2) */\n\
             #include \"abanto_sdk.h\"\n\
             \n\
             static const uint8_t SVC_FS[]    = \"fs.abantofs\";\n\
             static const uint8_t STATE_URI[] = \"abanto://users/appdata/{svc_name}/state.txt\";\n\
             static const uint8_t STATE_VAL[] = \"{svc_name}=ok\\n\";\n\
             static uint8_t g_io_buf[256];\n\
             \n\
             int64_t app_main(AbantoAppContext *ctx) {{\n\
                 if (ctx == NULL || ctx->abi_magic != ABANTO_ABI_MAGIC) {{\n\
                     return ABANTO_ERR_INVALID_HEADER;\n\
                 }}\n\
                 int32_t rc = abanto_sdk_bind_app_context(ctx);\n\
                 if (rc < 0) {{\n\
                     return rc;\n\
                 }}\n\
                 uint32_t fs_id = abanto_service_resolve(SVC_FS, sizeof(SVC_FS) - 1);\n\
                 if (fs_id != 0) {{\n\
                     int32_t h = abanto_fs_open(\n\
                         STATE_URI,\n\
                         sizeof(STATE_URI) - 1,\n\
                         VAULT_ACCESS_READ | VAULT_ACCESS_WRITE | VAULT_ACCESS_FORGE\n\
                     );\n\
                     if (h >= 3) {{\n\
                         abanto_fs_write(h, STATE_VAL, sizeof(STATE_VAL) - 1);\n\
                         (void)abanto_fs_read(h, g_io_buf, sizeof(g_io_buf));\n\
                         abanto_fs_close(h);\n\
                     }}\n\
                 }}\n\
                 return ABANTO_SDK_OK;\n\
             }}\n\
             \n\
             int64_t app_close(AbantoAppContext *ctx) {{\n\
                 (void)ctx;\n\
                 return ABANTO_SDK_OK;\n\
             }}\n"
        ),
        PkgKind::AppGui => format!(
            "/* {name} - ABANTO Freestanding Zero-Heap ASUTRA-GUI App (.aep / AEP8 v2) */\n\
             #include \"abanto_sdk.h\"\n\
             \n\
             static const uint8_t WIN_TITLE[] = \"{name}\";\n\
             static const uint8_t BANNER[]    = \"ASUTRA-GUI ZERO-HEAP APP\";\n\
             \n\
             static void ab_pulse_emit(const AbantoDoorbellRingHeader *ring, uint64_t tag) {{\n\
                 if (ring == NULL) {{\n\
                     return;\n\
                 }}\n\
                 AbantoDoorbellDesc desc;\n\
                 for (size_t i = 0; i < sizeof(desc); ++i) {{\n\
                     ((uint8_t *)&desc)[i] = 0;\n\
                 }}\n\
                 desc.op  = ABANTO_DB_OP_NOP;\n\
                 desc.tag = tag;\n\
                 (void)abanto_doorbell_push_fastpath(ring, &desc);\n\
             }}\n\
             \n\
             int64_t app_main(AbantoAppContext *ctx) {{\n\
                 if (ctx == NULL || ctx->abi_magic != ABANTO_ABI_MAGIC) {{\n\
                     return ABANTO_ERR_INVALID_HEADER;\n\
                 }}\n\
                 int32_t rc = abanto_sdk_bind_app_context(ctx);\n\
                 if (rc < 0) {{\n\
                     return rc;\n\
                 }}\n\
                 int32_t win = abanto_gui_create_window(WIN_TITLE, sizeof(WIN_TITLE) - 1, 420, 220);\n\
                 if (win > 0) {{\n\
                     abanto_gui_draw_rect(win, 0, 0, 420, 220, 0xFF091D3Au);\n\
                     abanto_gui_draw_rect(win, 16, 16, 388, 40, 0xFF134E8Au);\n\
                     abanto_gui_draw_text(win, 28, 30, BANNER, sizeof(BANNER) - 1, 0xFFE0F2FEu);\n\
                     abanto_gui_present(win);\n\
                     for (uint64_t frame = 0; frame < 4; ++frame) {{\n\
                         ab_pulse_emit(NULL, frame);\n\
                     }}\n\
                 }}\n\
                 return ABANTO_SDK_OK;\n\
             }}\n\
             \n\
             int64_t app_close(AbantoAppContext *ctx) {{\n\
                 (void)ctx;\n\
                 return ABANTO_SDK_OK;\n\
             }}\n"
        ),
        PkgKind::Drv => format!(
            "/* {name} - ABANTO Freestanding Zero-Heap Driver (.adm / ADM8 v2) */\n\
             #include \"abanto_drv.h\"\n\
             \n\
             static const uint8_t DRV_SVC_NAME[] = \"drv.{svc_name}\";\n\
             static const uint8_t MSG_INIT[]     = \"{name} initialized (ADM8 v2 PQC)\";\n\
             static const uint8_t MSG_MMIO_OK[]  = \"PCIe BAR0 MMIO window claimed\";\n\
             static const uint8_t MSG_DMA_OK[]   = \"Static 4KiB zero-heap DMA pool ready\";\n\
             static const uint8_t MSG_UNLOAD[]   = \"{name} unloaded cleanly\";\n\
             \n\
             static uint64_t g_mmio_va = 0;\n\
             static uint64_t g_dma_va  = 0;\n\
             static uint64_t g_dma_pa  = 0;\n\
             static int32_t  g_drv_id  = 0;\n\
             \n\
             int64_t module_init(AbantoDriverContext *ctx) {{\n\
                 if (ctx == NULL || ctx->abi_magic != ABANTO_DRV_ABI_MAGIC) {{\n\
                     return ABANTO_DRV_ERR_INVALID_HDR;\n\
                 }}\n\
                 int32_t rc = abanto_drv_bind_context(ctx);\n\
                 if (rc < 0) {{\n\
                     return rc;\n\
                 }}\n\
                 g_drv_id = abanto_drv_register(\n\
                     DRV_SVC_NAME,\n\
                     sizeof(DRV_SVC_NAME) - 1,\n\
                     ABANTO_DRV_AUTO_ID,\n\
                     ctx->driver_rev,\n\
                     0\n\
                 );\n\
                 if (g_drv_id < 0) {{\n\
                     return g_drv_id;\n\
                 }}\n\
                 abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_INIT, sizeof(MSG_INIT) - 1);\n\
                 if (abanto_drv_map_mmio(0, 4096, &g_mmio_va) == ABANTO_DRV_OK) {{\n\
                     abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_MMIO_OK, sizeof(MSG_MMIO_OK) - 1);\n\
                 }}\n\
                 if (abanto_drv_alloc_static_dma(4096, 4096, &g_dma_va, &g_dma_pa) == ABANTO_DRV_OK) {{\n\
                     abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_DMA_OK, sizeof(MSG_DMA_OK) - 1);\n\
                 }}\n\
                 if (ctx->irq_line != 0xFF) {{\n\
                     (void)abanto_drv_ack_irq(ctx->irq_line);\n\
                 }}\n\
                 return ABANTO_DRV_OK;\n\
             }}\n\
             \n\
             int64_t module_unload(AbantoDriverContext *ctx) {{\n\
                 (void)ctx;\n\
                 abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD, sizeof(MSG_UNLOAD) - 1);\n\
                 g_mmio_va = 0;\n\
                 g_dma_va  = 0;\n\
                 g_dma_pa  = 0;\n\
                 return ABANTO_DRV_OK;\n\
             }}\n"
        ),
    }
}

fn generate_zig_template(name: &str, kind: PkgKind) -> String {
    let svc_name = name.replace('-', "_");
    match kind {
        PkgKind::Os | PkgKind::Gui => {
            let (kind_banner, role_val, base_hex) = if kind == PkgKind::Os {
                ("Custom OS Shell (.aos / AOS8)", "1", "0x0040_0000")
            } else {
                ("Custom Desktop Compositor (.aui / AUI8)", "2", "0x0080_0000")
            };
            format!(
                "// {name} - ABANTO Freestanding Zero-Heap Zig {kind_banner}\n\
                 // Base VA: {base_hex} | Kernel ABI v8.3 (Syscall 33/34/37/38)\n\
                 const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
                 const EXPECTED_ROLE: u32 = {role_val};\n\
                 const SYS_MMAP: u64 = 33;\n\
                 const SYS_MUNMAP: u64 = 34;\n\
                 const SYS_AUDIO_SUBMIT: u64 = 37;\n\
                 const SYS_LOOKUP_SERVICE: u64 = 38;\n\
                 const AUDIO_RING_VA: u64 = 0x0000_0038_0000_0000;\n\
                 const AUDIO_RING_MAGIC: u32 = 0x4455_4141;\n\
                 const SVC_WEB_ENGINE = \"abanto.web_engine\";\n\
                 \n\
                 const ServiceLookupResult = extern struct {{\n\
                     service_id: u16,\n\
                     reserved: u16,\n\
                     flags: u32,\n\
                     ipc_cap_handle: u64,\n\
                     ipc_cap_tag: u64,\n\
                 }};\n\
                 \n\
                 inline fn syscall4(num: u64, a0: u64, a1: u64, a2: u64, a3: u64) i64 {{\n\
                     return asm volatile (\"syscall\"\n\
                         : [ret] \"={{rax}}\" (-> i64),\n\
                         : [num] \"{{rax}}\" (num),\n\
                           [a0] \"{{rdi}}\" (a0),\n\
                           [a1] \"{{rsi}}\" (a1),\n\
                           [a2] \"{{rdx}}\" (a2),\n\
                           [a3] \"{{r10}}\" (a3),\n\
                         : \"rcx\", \"r11\", \"memory\"\n\
                     );\n\
                 }}\n\
                 \n\
                 export fn _start() linksection(\".text._start\") callconv(.Naked) noreturn {{\n\
                     asm volatile (\n\
                         \"test %rdi, %rdi\\n\"\n\
                         \"jz 1f\\n\"\n\
                         \"call abanto_entry_v83\\n\"\n\
                         \"1: mov $60, %rax\\n\"\n\
                         \"xor %rdi, %rdi\\n\"\n\
                         \"syscall\\n\"\n\
                         \"2: pause\\n\"\n\
                         \"jmp 2b\\n\"\n\
                     );\n\
                 }}\n\
                 \n\
                 export fn abanto_entry_v83(handoff_ptr: ?*const anyopaque) callconv(.C) void {{\n\
                     _ = EXPECTED_ROLE;\n\
                     const ptr = handoff_ptr orelse return;\n\
                     const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                     if (magic.* != ABANTO_ABI_MAGIC) return;\n\
                     const arena = syscall4(SYS_MMAP, 0, 4096, 0x3, 0x22);\n\
                     if (arena > 0) {{\n\
                         _ = syscall4(SYS_MUNMAP, @intCast(arena), 4096, 0, 0);\n\
                     }}\n\
                     const aring_magic: *const u32 = @ptrFromInt(AUDIO_RING_VA);\n\
                     if (aring_magic.* == AUDIO_RING_MAGIC) {{\n\
                         _ = syscall4(SYS_AUDIO_SUBMIT, 0, 0, 0, 0);\n\
                     }}\n\
                     var web_svc = ServiceLookupResult{{ .service_id = 0, .reserved = 0, .flags = 0, .ipc_cap_handle = 0, .ipc_cap_tag = 0 }};\n\
                     _ = syscall4(SYS_LOOKUP_SERVICE, @intFromPtr(SVC_WEB_ENGINE.ptr), SVC_WEB_ENGINE.len, @intFromPtr(&web_svc), 0);\n\
                 }}\n"
            )
        }
        PkgKind::Cli => format!(
            "// {name} - ABANTO Freestanding Zero-Heap Zig CLI App (.aep / AEP8 v2)\n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const VAULT_ACCESS_RW_FORGE: u32 = (1 << 0) | (1 << 1) | (1 << 2);\n\
             \n\
             extern fn abanto_sdk_bind_app_context(ctx: ?*const anyopaque) callconv(.C) i32;\n\
             extern fn abanto_service_resolve(name_ptr: [*]const u8, name_len: usize) callconv(.C) u32;\n\
             extern fn abanto_fs_open(path_ptr: [*]const u8, path_len: usize, flags: u32) callconv(.C) i32;\n\
             extern fn abanto_fs_write(vault_handle: i32, buf: [*]const u8, len: usize) callconv(.C) isize;\n\
             extern fn abanto_fs_close(vault_handle: i32) callconv(.C) i32;\n\
             \n\
             const SVC_FS = \"fs.abantofs\";\n\
             const STATE_URI = \"abanto://users/appdata/{svc_name}/state.txt\";\n\
             const STATE_VAL = \"{svc_name}=ok\\n\";\n\
             \n\
             export fn app_main(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 const ptr = ctx orelse return -4;\n\
                 const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                 if (magic.* != ABANTO_ABI_MAGIC) return -4;\n\
                 const rc = abanto_sdk_bind_app_context(ptr);\n\
                 if (rc < 0) return rc;\n\
                 if (abanto_service_resolve(SVC_FS.ptr, SVC_FS.len) != 0) {{\n\
                     const h = abanto_fs_open(STATE_URI.ptr, STATE_URI.len, VAULT_ACCESS_RW_FORGE);\n\
                     if (h >= 3) {{\n\
                         _ = abanto_fs_write(h, STATE_VAL.ptr, STATE_VAL.len);\n\
                         _ = abanto_fs_close(h);\n\
                     }}\n\
                 }}\n\
                 return 0;\n\
             }}\n\
             \n\
             export fn app_close(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 _ = ctx;\n\
                 return 0;\n\
             }}\n"
        ),
        PkgKind::AppGui => format!(
            "// {name} - ABANTO Freestanding Zero-Heap Zig GUI App (.aep / AEP8 v2)\n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             \n\
             extern fn abanto_sdk_bind_app_context(ctx: ?*const anyopaque) callconv(.C) i32;\n\
             extern fn abanto_gui_create_window(title_ptr: [*]const u8, title_len: usize, w: u32, h: u32) callconv(.C) i32;\n\
             extern fn abanto_gui_draw_rect(win_id: i32, x: i32, y: i32, w: u32, h: u32, argb: u32) callconv(.C) i32;\n\
             extern fn abanto_gui_draw_text(win_id: i32, x: i32, y: i32, text_ptr: [*]const u8, text_len: usize, argb: u32) callconv(.C) i32;\n\
             extern fn abanto_gui_present(win_id: i32) callconv(.C) i32;\n\
             \n\
             const WIN_TITLE = \"{name}\";\n\
             const BANNER = \"ASUTRA-GUI ZIG ZERO-HEAP\";\n\
             \n\
             export fn app_main(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 const ptr = ctx orelse return -4;\n\
                 const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                 if (magic.* != ABANTO_ABI_MAGIC) return -4;\n\
                 const rc = abanto_sdk_bind_app_context(ptr);\n\
                 if (rc < 0) return rc;\n\
                 const win = abanto_gui_create_window(WIN_TITLE.ptr, WIN_TITLE.len, 420, 220);\n\
                 if (win > 0) {{\n\
                     _ = abanto_gui_draw_rect(win, 0, 0, 420, 220, 0xFF091D3A);\n\
                     _ = abanto_gui_draw_rect(win, 16, 16, 388, 40, 0xFF134E8A);\n\
                     _ = abanto_gui_draw_text(win, 28, 30, BANNER.ptr, BANNER.len, 0xFFE0F2FE);\n\
                     _ = abanto_gui_present(win);\n\
                 }}\n\
                 return 0;\n\
             }}\n\
             \n\
             export fn app_close(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 _ = ctx;\n\
                 return 0;\n\
             }}\n"
        ),
        PkgKind::Drv => format!(
            "// {name} - ABANTO Freestanding Zero-Heap Zig Driver (.adm / ADM8 v2)\n\
             const ABANTO_DRV_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const ABANTO_DRV_AUTO_ID: u16 = 0;\n\
             const ABANTO_DRV_LOG_INFO: u32 = 0;\n\
             \n\
             extern fn abanto_drv_bind_context(ctx: ?*const anyopaque) callconv(.C) i32;\n\
             extern fn abanto_drv_register(name_ptr: [*]const u8, name_len: usize, requested_id: u16, version: u16, dispatch_fn: u64) callconv(.C) i32;\n\
             extern fn abanto_drv_map_mmio(bar_index: u32, size_bytes: usize, out_vaddr: *u64) callconv(.C) i32;\n\
             extern fn abanto_drv_alloc_static_dma(byte_len: usize, align_val: usize, out_vaddr: *u64, out_phys: *u64) callconv(.C) i32;\n\
             extern fn abanto_drv_log(level: u32, msg_ptr: [*]const u8, msg_len: usize) callconv(.C) i32;\n\
             \n\
             const DRV_SVC = \"drv.{svc_name}\";\n\
             const MSG_INIT = \"{name} initialized (Zig ADM8 v2)\";\n\
             const MSG_UNLOAD = \"{name} unloaded cleanly\";\n\
             \n\
             var g_mmio_va: u64 = 0;\n\
             var g_dma_va: u64 = 0;\n\
             var g_dma_pa: u64 = 0;\n\
             \n\
             export fn module_init(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 const ptr = ctx orelse return -4;\n\
                 const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                 if (magic.* != ABANTO_DRV_ABI_MAGIC) return -4;\n\
                 const rc = abanto_drv_bind_context(ptr);\n\
                 if (rc < 0) return rc;\n\
                 const id = abanto_drv_register(DRV_SVC.ptr, DRV_SVC.len, ABANTO_DRV_AUTO_ID, 1, 0);\n\
                 if (id < 0) return id;\n\
                 _ = abanto_drv_map_mmio(0, 4096, &g_mmio_va);\n\
                 _ = abanto_drv_alloc_static_dma(4096, 4096, &g_dma_va, &g_dma_pa);\n\
                 _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_INIT.ptr, MSG_INIT.len);\n\
                 return 0;\n\
             }}\n\
             \n\
             export fn module_unload(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 _ = ctx;\n\
                 _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD.ptr, MSG_UNLOAD.len);\n\
                 g_mmio_va = 0;\n\
                 g_dma_va = 0;\n\
                 g_dma_pa = 0;\n\
                 return 0;\n\
             }}\n"
        ),
    }
}

fn load_project_meta(proj_dir: &Path) -> ProjectMeta {
    let default_name = proj_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("abanto_pkg")
        .to_string();

    let mut meta = ProjectMeta {
        name: default_name,
        lang: Lang::C,
        kind: PkgKind::Cli,
        arch: TargetArch::X86_64,
        id: 0,
        rev: 1,
        pci_vendor: 0x8086,
        pci_device: 0x100E,
        seal: true,
    };

    let manifest_path = proj_dir.join("abanto-forge.toml");
    let mut lang_set = false;
    let mut kind_set = false;
    if let Ok(text) = fs::read_to_string(&manifest_path) {
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                match key {
                    "name" => meta.name = val.to_string(),
                    "lang" => {
                        if let Some(l) = Lang::from_str(val) {
                            meta.lang = l;
                            lang_set = true;
                        }
                    }
                    "kind" => {
                        if let Some(kd) = PkgKind::from_str(val) {
                            meta.kind = kd;
                            kind_set = true;
                        }
                    }
                    "arch" => {
                        if let Some(ar) = TargetArch::from_str(val) {
                            meta.arch = ar;
                        }
                    }
                    "id" => meta.id = val.parse::<u16>().unwrap_or(0),
                    "rev" => meta.rev = val.parse::<u16>().unwrap_or(1),
                    "pci_vendor" => {
                        if let Some(pv) = parse_hex_u16(val) {
                            meta.pci_vendor = pv;
                        }
                    }
                    "pci_device" => {
                        if let Some(pd) = parse_hex_u16(val) {
                            meta.pci_device = pd;
                        }
                    }
                    "seal" => meta.seal = val.eq_ignore_ascii_case("true") || val == "1",
                    _ => {}
                }
            }
        }
    }

    if !lang_set {
        if proj_dir.join("Cargo.toml").is_file() {
            meta.lang = Lang::Rust;
        } else if proj_dir.join("src/main.zig").is_file() || proj_dir.join("build.zig").is_file() {
            meta.lang = Lang::Zig;
        } else if proj_dir.join("src/main.cpp").is_file() || proj_dir.join("src/main.cc").is_file() {
            meta.lang = Lang::Cpp;
        } else if proj_dir.join("src/main.c").is_file() {
            meta.lang = Lang::C;
        }
    }

    if !kind_set {
        if proj_dir.join("linker/os-aos.ld").is_file() && !proj_dir.join("linker/gui-aui.ld").is_file() {
            meta.kind = PkgKind::Os;
        } else if proj_dir.join("linker/gui-aui.ld").is_file() && !proj_dir.join("linker/os-aos.ld").is_file() {
            meta.kind = PkgKind::Gui;
        } else {
            let src_cand = proj_dir.join("src/main.rs");
            let c_cand = proj_dir.join("src/main.c");
            let z_cand = proj_dir.join("src/main.zig");
            for cand in [src_cand, c_cand, z_cand] {
                if let Ok(src) = fs::read_to_string(&cand) {
                    if src.contains("module_init") && src.contains("module_unload") {
                        meta.kind = PkgKind::Drv;
                        break;
                    }
                    if src.contains("ABANTO_ROLE_ASUTRA_GUI") {
                        meta.kind = PkgKind::Gui;
                        break;
                    }
                    if src.contains("ABANTO_ROLE_ABANTO_OS") {
                        meta.kind = PkgKind::Os;
                        break;
                    }
                }
            }
        }
    }

    meta
}

fn find_asset(proj_dir: &Path, rel_in_proj: &str, rel_in_sdk: &str, repo_fallback: &str) -> PathBuf {
    let local = proj_dir.join(rel_in_proj);
    if local.is_file() {
        return local;
    }
    if let Some(sdk_root) = resolve_sdk_root() {
        let a = sdk_root.join(rel_in_sdk);
        if a.is_file() {
            return a;
        }
        let b = sdk_root.join(repo_fallback);
        if b.is_file() {
            return b;
        }
    }
    local
}

fn cmd_build(args: &[String]) {
    let mut project_dir: Option<PathBuf> = None;
    let mut install_img: Option<PathBuf> = None;
    let mut out_override: Option<PathBuf> = None;
    let mut seal_override: Option<bool> = None;
    let mut arch_override: Option<TargetArch> = None;
    let mut id_override: Option<u16> = None;
    let mut vid_override: Option<u16> = None;
    let mut did_override: Option<u16> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--install-img" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --install-img"));
            install_img = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--install-img=") {
            install_img = Some(PathBuf::from(v));
        } else if a == "--arch" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --arch (expected x86_64, aarch64, or universal)"));
            arch_override = Some(
                TargetArch::from_str(v)
                    .unwrap_or_else(|| die(&format!("Unsupported --arch '{v}' (expected x86_64, aarch64, or universal)"))),
            );
        } else if let Some(v) = a.strip_prefix("--arch=") {
            arch_override = Some(
                TargetArch::from_str(v)
                    .unwrap_or_else(|| die(&format!("Unsupported --arch '{v}' (expected x86_64, aarch64, or universal)"))),
            );
        } else if a == "--universal" {
            arch_override = Some(TargetArch::Universal);
        } else if a == "--out" || a == "-o" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --out"));
            out_override = Some(PathBuf::from(v));
        } else if a == "--seal" {
            seal_override = Some(true);
        } else if a == "--no-seal" {
            seal_override = Some(false);
        } else if a == "--id" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --id"));
            id_override = Some(v.parse::<u16>().unwrap_or_else(|_| die("Invalid --id integer")));
        } else if a == "--vid" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --vid"));
            vid_override = Some(parse_hex_u16(v).unwrap_or_else(|| die("Invalid --vid hex value")));
        } else if a == "--did" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --did"));
            did_override = Some(parse_hex_u16(v).unwrap_or_else(|| die("Invalid --did hex value")));
        } else if a.starts_with('-') {
            die(&format!("Unknown flag for 'build': {a}"));
        } else if project_dir.is_none() {
            project_dir = Some(PathBuf::from(a));
        } else {
            die(&format!("Unexpected positional argument: {a}"));
        }
        i += 1;
    }

    let proj = project_dir.unwrap_or_else(|| die("Usage: abanto-forge build <project_dir> [--arch <x86_64|aarch64>] [--install-img <path/to/abanto.img>]"));
    if !proj.is_dir() {
        die(&format!("Project directory '{}' does not exist", proj.display()));
    }

    let mut meta = load_project_meta(&proj);
    if let Some(ar) = arch_override {
        meta.arch = ar;
    }
    if let Some(s) = seal_override {
        meta.seal = s;
    }
    if let Some(id) = id_override {
        meta.id = id;
    }
    if let Some(v) = vid_override {
        meta.pci_vendor = v;
    }
    if let Some(d) = did_override {
        meta.pci_device = d;
    }

    let build_dir = proj.join("build");
    fs::create_dir_all(&build_dir).unwrap_or_else(|e| die(&format!("Failed to create {}: {e}", build_dir.display())));

    if meta.arch == TargetArch::Universal {
        let out_path = out_override.unwrap_or_else(|| build_dir.join(format!("{}.{}", meta.name, meta.kind.ext())));
        let uir_candidate = proj.join("src/main.uir");
        let uir_bytes = if uir_candidate.is_file() {
            let raw = fs::read(&uir_candidate)
                .unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", uir_candidate.display())));
            validate_uir_payload(&raw, &uir_candidate.display().to_string());
            raw
        } else {
            let (mod_kind, cap_flags) = default_uir_profile(meta.kind);
            build_default_uir_stub(mod_kind, cap_flags)
        };
        pack_universal_module(
            &uir_bytes,
            &out_path,
            meta.kind,
            meta.id,
            meta.rev,
            meta.pci_vendor,
            meta.pci_device,
        );
        if let Some(img_path) = install_img {
            let pkg_bytes = fs::read(&out_path)
                .unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", out_path.display())));
            let vfs_path = if meta.kind == PkgKind::Os {
                format!("/system/{}.aos", meta.name)
            } else if meta.kind == PkgKind::Gui {
                format!("/system/{}.aui", meta.name)
            } else if meta.kind.is_driver() {
                format!("/system/drivers/{}.adm", meta.name)
            } else {
                format!("/apps/{}.aep", meta.name)
            };
            inject_into_afs24_image(&img_path, &vfs_path, &pkg_bytes);
            println!(
                "[abanto-forge] Installed universal module into {} as abanto:/{vfs_path}",
                img_path.display()
            );
        }
        return;
    }

    let base_linker_script = find_asset(
        &proj,
        &format!("linker/{}", meta.kind.linker_script()),
        &format!("linker/{}", meta.kind.linker_script()),
        meta.kind.repo_linker_fallback(),
    );
    if !base_linker_script.is_file() {
        die(&format!("Linker script '{}' not found. Set ABANTO_SDK_HOME.", base_linker_script.display()));
    }
    validate_linker_script_wx(&base_linker_script);

    // Automatically adapt ELF output format/arch headers for cross-building --arch aarch64.
    let linker_script = if meta.arch == TargetArch::Aarch64 {
        let raw_ld = fs::read_to_string(&base_linker_script)
            .unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", base_linker_script.display())));
        let patched_ld = raw_ld
            .replace("OUTPUT_FORMAT(elf64-x86-64)", "OUTPUT_FORMAT(elf64-littleaarch64)")
            .replace("OUTPUT_ARCH(i386:x86-64)", "OUTPUT_ARCH(aarch64)");
        let gen_ld = build_dir.join(format!("{}.aarch64.ld", meta.name));
        fs::write(&gen_ld, patched_ld)
            .unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", gen_ld.display())));
        gen_ld
    } else {
        base_linker_script
    };

    let sdk_fallback = format!("target/{}/release/libabanto_sdk.a", meta.arch.rust_triple());
    let sdk_lib = find_asset(
        &proj,
        "lib/libabanto_sdk.a",
        "lib/libabanto_sdk.a",
        &sdk_fallback,
    );
    let include_dir = if proj.join("include/abanto_sdk.h").is_file() {
        proj.join("include")
    } else if let Some(sdk_root) = resolve_sdk_root() {
        if sdk_root.join("include/abanto_sdk.h").is_file() {
            sdk_root.join("include")
        } else {
            sdk_root.join("crates/abanto-sdk/include")
        }
    } else {
        proj.join("include")
    };
    validate_abi_v83_compat(&proj, &include_dir);

    let elf_path = build_dir.join(format!("{}.elf", meta.name));
    let out_path = out_override.unwrap_or_else(|| build_dir.join(format!("{}.{}", meta.name, meta.kind.ext())));

    println!(
        "[abanto-forge] Building '{}' (lang={}, kind={}, arch={}({}), zero-heap, ABI=v8.3, linker={})",
        meta.name,
        meta.lang.as_str(),
        meta.kind.as_str(),
        meta.arch.as_str(),
        meta.arch.id(),
        linker_script.display()
    );

    match meta.lang {
        Lang::C | Lang::Cpp => {
            let src_file = if meta.lang == Lang::Cpp {
                if proj.join("src/main.cpp").is_file() {
                    proj.join("src/main.cpp")
                } else {
                    proj.join("src/main.cc")
                }
            } else {
                proj.join("src/main.c")
            };
            if !src_file.is_file() {
                die(&format!("Source file '{}' not found", src_file.display()));
            }
            let obj_path = build_dir.join(format!("{}.o", meta.name));
            let cc = if meta.lang == Lang::Cpp { "clang++" } else { "clang" };
            let mut c_cmd = Command::new(cc);
            c_cmd
                .arg(format!("--target={}", meta.arch.c_triple()))
                .args([
                    "-ffreestanding",
                    "-fno-stack-protector",
                    "-fno-pie",
                    "-O2",
                ]);
            if meta.arch == TargetArch::X86_64 {
                c_cmd.arg("-mno-red-zone");
            }
            if meta.lang == Lang::Cpp {
                c_cmd.args(["-fno-exceptions", "-fno-rtti"]);
            }
            c_cmd
                .arg(format!("-I{}", include_dir.display()))
                .arg("-c")
                .arg(&src_file)
                .arg("-o")
                .arg(&obj_path);
            run_checked(&mut c_cmd, cc);

            let mut ld_cmd = Command::new("ld.lld");
            ld_cmd
                .arg("-T")
                .arg(&linker_script)
                .arg("--no-pie")
                .arg(&obj_path);
            if sdk_lib.is_file() {
                ld_cmd.arg(&sdk_lib);
            } else {
                eprintln!("[abanto-forge] WARN: libabanto_sdk.a not found; linking with --unresolved-symbols=ignore-all");
                ld_cmd.arg("--unresolved-symbols=ignore-all");
            }
            ld_cmd.arg("-o").arg(&elf_path);
            run_checked(&mut ld_cmd, "ld.lld");
        }
        Lang::Zig => {
            let src_file = proj.join("src/main.zig");
            if !src_file.is_file() {
                die(&format!("Source file '{}' not found", src_file.display()));
            }
            let obj_path = build_dir.join(format!("{}.o", meta.name));
            let mut z_cmd = Command::new("zig");
            z_cmd
                .args([
                    "build-obj",
                    "-target",
                    meta.arch.zig_triple(),
                    "-O",
                    "ReleaseSmall",
                    "-fno-stack-protector",
                ]);
            if meta.arch == TargetArch::X86_64 {
                z_cmd.arg("-mno-red-zone");
            }
            z_cmd
                .arg(format!("-femit-bin={}", obj_path.display()))
                .arg(&src_file);
            run_checked(&mut z_cmd, "zig");

            let mut ld_cmd = Command::new("ld.lld");
            ld_cmd
                .arg("-T")
                .arg(&linker_script)
                .arg("--no-pie")
                .arg(&obj_path);
            if sdk_lib.is_file() {
                ld_cmd.arg(&sdk_lib);
            } else {
                eprintln!("[abanto-forge] WARN: libabanto_sdk.a not found; linking with --unresolved-symbols=ignore-all");
                ld_cmd.arg("--unresolved-symbols=ignore-all");
            }
            ld_cmd.arg("-o").arg(&elf_path);
            run_checked(&mut ld_cmd, "ld.lld");
        }
        Lang::Rust => {
            let rust_triple = meta.arch.rust_triple();
            let mut r_cmd = Command::new("cargo");
            r_cmd
                .current_dir(&proj)
                .args([
                    "rustc",
                    "--lib",
                    "--release",
                    "--target",
                    rust_triple,
                    "-Z",
                    "build-std=core,compiler_builtins",
                    "-Z",
                    "build-std-features=compiler-builtins-mem",
                    "--",
                    "--crate-type=staticlib",
                ]);
            run_checked(&mut r_cmd, "cargo rustc");

            let crate_ident = meta.name.replace('-', "_");
            let user_archive = proj
                .join(format!("target/{rust_triple}/release"))
                .join(format!("lib{crate_ident}.a"));
            if !user_archive.is_file() {
                die(&format!("Expected staticlib '{}' not found after cargo build", user_archive.display()));
            }
            let mut ld_cmd = Command::new("ld.lld");
            ld_cmd
                .arg("-T")
                .arg(&linker_script)
                .arg("--no-pie")
                .arg("--allow-multiple-definition")
                .arg("--whole-archive")
                .arg(&user_archive)
                .arg("--no-whole-archive");
            if sdk_lib.is_file() {
                ld_cmd.arg(&sdk_lib);
            } else {
                ld_cmd.arg("--unresolved-symbols=ignore-all");
            }
            ld_cmd.arg("-o").arg(&elf_path);
            run_checked(&mut ld_cmd, "ld.lld");
        }
    }

    if meta.kind.is_system_module() {
        let (magic, module_type, base_va) = match meta.kind {
            PkgKind::Os => (MAGIC_AOS8, MODULE_TYPE_OS, ABANTO_OS_BASE_VA),
            _ => (MAGIC_AUI8, MODULE_TYPE_GUI, ASUTRA_GUI_BASE_VA),
        };
        pack_system_module_v8(&elf_path, &out_path, magic, module_type, base_va, meta.arch);
    } else if meta.kind.is_driver() {
        pack_adm_v2(
            &elf_path,
            &out_path,
            meta.id,
            meta.pci_vendor,
            meta.pci_device,
            meta.seal,
            meta.arch,
        );
    } else {
        pack_aep_v2(&elf_path, &out_path, meta.id, meta.rev, 1, meta.arch);
    }

    if let Some(img_path) = install_img {
        let pkg_bytes = fs::read(&out_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", out_path.display())));
        let vfs_path = if meta.kind == PkgKind::Os {
            format!("/system/{}.aos", meta.name)
        } else if meta.kind == PkgKind::Gui {
            format!("/system/{}.aui", meta.name)
        } else if meta.kind.is_driver() {
            format!("/system/drivers/{}.adm", meta.name)
        } else {
            format!("/apps/{}.aep", meta.name)
        };
        inject_into_afs24_image(&img_path, &vfs_path, &pkg_bytes);
        if meta.kind.is_system_module() {
            println!("[abanto-forge] Installed into {} as abanto:/{vfs_path}", img_path.display());
        } else if meta.kind.is_driver() {
            println!("[abanto-forge] Installed into {} as abanto://{}.adm", img_path.display(), vfs_path.trim_start_matches('/').trim_end_matches(".adm"));
            println!("[abanto-forge] In ABANTO-OS: amk driver verify abanto:/{vfs_path} && amk driver load abanto:/{vfs_path}");
        } else {
            println!("[abanto-forge] Installed into {} as abanto://{}.aep", img_path.display(), vfs_path.trim_start_matches('/').trim_end_matches(".aep"));
            println!("[abanto-forge] In ABANTO-OS: apm run abanto:/{vfs_path}");
        }
    }
}

fn run_checked(cmd: &mut Command, tool_name: &str) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| die(&format!("Failed to spawn '{tool_name}': {e}")));
    if !status.success() {
        die(&format!("'{tool_name}' failed with status {status}"));
    }
}

fn validate_linker_script_wx(linker_script: &Path) {
    let text = fs::read_to_string(linker_script).unwrap_or_else(|e| {
        die(&format!("Failed to read linker script '{}': {e}", linker_script.display()))
    });
    if !text.contains("PHDRS") {
        die(&format!(
            "Linker script '{}' is missing PHDRS strict W^X segments (text/rodata/data)",
            linker_script.display()
        ));
    }
    if text.contains("FLAGS(7)") || text.contains("FLAGS(0x7)") {
        die(&format!(
            "Linker script '{}' requests RWX (FLAGS(7)) segment; strict W^X forbids W+X",
            linker_script.display()
        ));
    }
    let align_count = text.matches("ALIGN(0x1000)").count();
    if align_count < 2
        || !text.contains(".text")
        || !text.contains(".rodata")
        || !text.contains(".data")
        || !text.contains(".bss")
    {
        die(&format!(
            "Linker script '{}' must enforce ALIGN(0x1000) page boundaries between .text (R+X), .rodata (R+NX), and .data/.bss (RW+NX)",
            linker_script.display()
        ));
    }
}

fn validate_abi_v83_compat(proj_dir: &Path, include_dir: &Path) {
    let sdk_h = include_dir.join("abanto_sdk.h");
    if sdk_h.is_file() {
        if let Ok(hdr) = fs::read_to_string(&sdk_h) {
            for (sym, desc) in [
                ("ABANTO_SYS_MMAP", "Syscall 33 (Mmap)"),
                ("ABANTO_SYS_MUNMAP", "Syscall 34 (Munmap)"),
                ("ABANTO_SYS_AUDIO_SUBMIT", "Syscall 37 (AudioSubmit)"),
                ("ABANTO_SYS_LOOKUP_SERVICE", "Syscall 38 (LookupService)"),
                ("AsutraAudioRing", "AsutraAudioRing (64 KiB page-aligned SPSC ring)"),
                ("0x0000003800000000", "AUDIO_RING_VA (0x0000_0038_0000_0000)"),
            ] {
                if !hdr.contains(sym) {
                    eprintln!(
                        "[abanto-forge] WARN: '{}' is missing ABI v8.3 symbol {desc} ({sym}); update abanto-sdk-kit headers",
                        sdk_h.display()
                    );
                }
            }
        }
    }
    let drv_h = include_dir.join("abanto_drv.h");
    if drv_h.is_file() {
        if let Ok(hdr) = fs::read_to_string(&drv_h) {
            if !hdr.contains("ABANTO_DRV_SYS_AUDIO_SUBMIT")
                || !hdr.contains("ABANTO_DRV_SYS_LOOKUP_SERVICE")
            {
                eprintln!(
                    "[abanto-forge] WARN: '{}' is missing ABI v8.3 Syscall 37/38 constants; update abanto-sdk-kit headers",
                    drv_h.display()
                );
            }
        }
    }
    for rel in ["src/main.rs", "src/main.c", "src/main.cpp", "src/main.zig"] {
        let p = proj_dir.join(rel);
        if let Ok(src) = fs::read_to_string(&p) {
            if src.contains("ADM_ID_AWE") {
                die(&format!(
                    "ABI v8.3 violation in '{}': hardcoded ADM_ID_AWE is forbidden; use Syscall 38 (LookupService) dynamically",
                    p.display()
                ));
            }
        }
    }
}

// ============================================================================
// Binary Format & PQC v2 Crypto (Bit-for-bit identical to xtask/src/main.rs)
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
        buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
    ])
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01B3;
    let mut h = OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in KECCAK_RC.iter() {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] = b[y5 + x] ^ ((!b[y5 + ((x + 1) % 5)]) & b[y5 + ((x + 2) % 5)]);
            }
        }
        state[0] ^= rc;
    }
}

fn sha3_256(input: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[input])
}

fn sha3_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut buf = [0u8; RATE];
    let mut buf_len = 0usize;
    for &part in parts {
        let mut off = 0usize;
        while off < part.len() {
            let take = (RATE - buf_len).min(part.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&part[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == RATE {
                for i in (0..RATE).step_by(8) {
                    state[i >> 3] ^= read_u64_le(&buf, i);
                }
                keccak_f1600(&mut state);
                buf_len = 0;
            }
        }
    }
    for b in buf[buf_len..].iter_mut() {
        *b = 0;
    }
    buf[buf_len] ^= 0x06;
    buf[RATE - 1] ^= 0x80;
    for i in (0..RATE).step_by(8) {
        state[i >> 3] ^= read_u64_le(&buf, i);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        *dst = ((state[idx >> 3] >> ((idx & 7) * 8)) & 0xFF) as u8;
    }
    out
}

fn shake256_xof(parts: &[&[u8]], out: &mut [u8]) {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut buf = [0u8; RATE];
    let mut buf_len = 0usize;
    for &part in parts {
        let mut off = 0usize;
        while off < part.len() {
            let take = (RATE - buf_len).min(part.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&part[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == RATE {
                for i in (0..RATE).step_by(8) {
                    state[i >> 3] ^= read_u64_le(&buf, i);
                }
                keccak_f1600(&mut state);
                buf_len = 0;
            }
        }
    }
    for b in buf[buf_len..].iter_mut() {
        *b = 0;
    }
    buf[buf_len] ^= 0x1F;
    buf[RATE - 1] ^= 0x80;
    for i in (0..RATE).step_by(8) {
        state[i >> 3] ^= read_u64_le(&buf, i);
    }
    keccak_f1600(&mut state);
    let mut squeeze_pos = 0usize;
    for dst in out.iter_mut() {
        if squeeze_pos == RATE {
            keccak_f1600(&mut state);
            squeeze_pos = 0;
        }
        *dst = ((state[squeeze_pos >> 3] >> ((squeeze_pos & 7) * 8)) & 0xFF) as u8;
        squeeze_pos += 1;
    }
}

fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let st = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        read_u32_le(key, 0), read_u32_le(key, 4), read_u32_le(key, 8), read_u32_le(key, 12),
        read_u32_le(key, 16), read_u32_le(key, 20), read_u32_le(key, 24), read_u32_le(key, 28),
        counter,
        read_u32_le(nonce, 0), read_u32_le(nonce, 4), read_u32_le(nonce, 8),
    ];
    let mut w = st;
    for _ in 0..10 {
        chacha_qr(&mut w, 0, 4, 8, 12); chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14); chacha_qr(&mut w, 3, 7, 11, 15);
        chacha_qr(&mut w, 0, 5, 10, 15); chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13); chacha_qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
    }
    out
}

fn poly1305_mac(key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let t0 = read_u32_le(key, 0) as u64;
    let t1 = read_u32_le(key, 4) as u64;
    let t2 = read_u32_le(key, 8) as u64;
    let t3 = read_u32_le(key, 12) as u64;
    let r = [
        t0 & 0x3FF_FFFF,
        ((t0 >> 26) | (t1 << 6)) & 0x3FF_FF03,
        ((t1 >> 20) | (t2 << 12)) & 0x3FF_C0FF,
        ((t2 >> 14) | (t3 << 18)) & 0x3F0_3FFF,
        (t3 >> 8) & 0x00F_FFFF,
    ];
    let s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
    let pad = [
        read_u32_le(key, 16) as u64,
        read_u32_le(key, 20) as u64,
        read_u32_le(key, 24) as u64,
        read_u32_le(key, 28) as u64,
    ];
    let mut h = [0u64; 5];
    let mut msg = Vec::with_capacity(aad.len() + data.len() + 48);
    msg.extend_from_slice(aad);
    while msg.len() % 16 != 0 { msg.push(0); }
    msg.extend_from_slice(data);
    while msg.len() % 16 != 0 { msg.push(0); }
    msg.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    msg.extend_from_slice(&(data.len() as u64).to_le_bytes());

    let mut idx = 0usize;
    while idx < msg.len() {
        let take = (msg.len() - idx).min(16);
        let mut padded = [0u8; 17];
        padded[..take].copy_from_slice(&msg[idx..idx + take]);
        padded[take] = 1;
        let w0 = read_u32_le(&padded, 0) as u64;
        let w1 = read_u32_le(&padded, 4) as u64;
        let w2 = read_u32_le(&padded, 8) as u64;
        let w3 = read_u32_le(&padded, 12) as u64;
        let hib = padded[16] as u64;
        h[0] += w0 & 0x3FF_FFFF;
        h[1] += ((w0 >> 26) | (w1 << 6)) & 0x3FF_FFFF;
        h[2] += ((w1 >> 20) | (w2 << 12)) & 0x3FF_FFFF;
        h[3] += ((w2 >> 14) | (w3 << 18)) & 0x3FF_FFFF;
        h[4] += (w3 >> 8) | (hib << 24);

        let d0 = h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1];
        let mut d1 = h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2];
        let mut d2 = h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3];
        let mut d3 = h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4];
        let mut d4 = h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0];
        let mut c = d0 >> 26; h[0] = d0 & 0x3FF_FFFF;
        d1 += c; c = d1 >> 26; h[1] = d1 & 0x3FF_FFFF;
        d2 += c; c = d2 >> 26; h[2] = d2 & 0x3FF_FFFF;
        d3 += c; c = d3 >> 26; h[3] = d3 & 0x3FF_FFFF;
        d4 += c; c = d4 >> 26; h[4] = d4 & 0x3FF_FFFF;
        h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3FF_FFFF; h[1] += c;
        idx += 16;
    }

    let mut c = h[1] >> 26; h[1] &= 0x3FF_FFFF; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3FF_FFFF; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3FF_FFFF; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3FF_FFFF; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3FF_FFFF; h[1] += c;

    let mut g0 = h[0] + 5; c = g0 >> 26; g0 &= 0x3FF_FFFF;
    let mut g1 = h[1] + c; c = g1 >> 26; g1 &= 0x3FF_FFFF;
    let mut g2 = h[2] + c; c = g2 >> 26; g2 &= 0x3FF_FFFF;
    let mut g3 = h[3] + c; c = g3 >> 26; g3 &= 0x3FF_FFFF;
    let g4 = (h[4] + c) as i64 - (1i64 << 26);
    if g4 >= 0 { h = [g0, g1, g2, g3, g4 as u64]; }

    let mut f0 = (h[0] | (h[1] << 26)) & 0xFFFF_FFFF;
    let mut f1 = ((h[1] >> 6) | (h[2] << 20)) & 0xFFFF_FFFF;
    let mut f2 = ((h[2] >> 12) | (h[3] << 14)) & 0xFFFF_FFFF;
    let mut f3 = ((h[3] >> 18) | (h[4] << 8)) & 0xFFFF_FFFF;
    f0 += pad[0];
    f1 += (f0 >> 32) + pad[1]; f0 &= 0xFFFF_FFFF;
    f2 += (f1 >> 32) + pad[2]; f1 &= 0xFFFF_FFFF;
    f3 += (f2 >> 32) + pad[3]; f2 &= 0xFFFF_FFFF;
    f3 &= 0xFFFF_FFFF;
    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn poly_mod_q(x: i32) -> u16 {
    let q = MLKEM_Q as i32;
    let mut r = x % q;
    if r < 0 {
        r += q;
    }
    r as u16
}

fn poly_mul_negacyclic(a: &[u16; MLKEM_N], b: &[u16; MLKEM_N], out: &mut [u16; MLKEM_N]) {
    let mut acc = [0i64; MLKEM_N];
    let q = MLKEM_Q as i64;
    for i in 0..MLKEM_N {
        let ai = a[i] as i64;
        for j in 0..MLKEM_N {
            let prod = ai * (b[j] as i64);
            let idx = i + j;
            if idx < MLKEM_N {
                acc[idx] += prod;
            } else {
                acc[idx - MLKEM_N] -= prod;
            }
        }
    }
    for k in 0..MLKEM_N {
        let mut v = acc[k] % q;
        if v < 0 {
            v += q;
        }
        out[k] = v as u16;
    }
}

fn sample_uniform_poly(seed: &[u8; 32], out: &mut [u16; MLKEM_N]) {
    let mut raw = [0u8; 1024];
    shake256_xof(&[b"ABANTO-MLKEM-A", seed], &mut raw);
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx < MLKEM_N && pos + 1 < raw.len() {
        let cand = u16::from_le_bytes([raw[pos], raw[pos + 1]]) & 0x0FFF;
        pos += 2;
        if cand < MLKEM_Q {
            out[idx] = cand;
            idx += 1;
        }
    }
    if idx != MLKEM_N {
        die("ML-KEM uniform sampling exhausted buffer");
    }
}

fn sample_small_poly(seed: &[u8; 32], label: &[u8], out: &mut [u16; MLKEM_N]) {
    let mut raw = [0u8; 64];
    shake256_xof(&[label, seed], &mut raw);
    for i in 0..MLKEM_N {
        let byte = raw[i >> 2];
        let shift = (i & 3) * 2;
        let b0 = ((byte >> shift) & 1) as i32;
        let b1 = ((byte >> (shift + 1)) & 1) as i32;
        out[i] = poly_mod_q(b0 - b1);
    }
}

fn pack_poly12(poly: &[u16; MLKEM_N], out: &mut [u8; 384]) {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < MLKEM_N {
        let c0 = poly[i] & 0x0FFF;
        let c1 = poly[i + 1] & 0x0FFF;
        out[o] = (c0 & 0xFF) as u8;
        out[o + 1] = (((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8;
        out[o + 2] = ((c1 >> 4) & 0xFF) as u8;
        i += 2;
        o += 3;
    }
}

fn unpack_poly12(inp: &[u8; 384], out: &mut [u16; MLKEM_N]) {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < MLKEM_N {
        let b0 = inp[o] as u16;
        let b1 = inp[o + 1] as u16;
        let b2 = inp[o + 2] as u16;
        out[i] = (b0 | ((b1 & 0x0F) << 8)) % MLKEM_Q;
        out[i + 1] = ((b1 >> 4) | (b2 << 4)) % MLKEM_Q;
        i += 2;
        o += 3;
    }
}

fn mlkem512_encapsulate_for_system(coins: &[u8; 32]) -> ([u8; MLKEM_CT_BYTES], [u8; 32]) {
    let mut a = [0u16; MLKEM_N];
    let mut s = [0u16; MLKEM_N];
    let mut e = [0u16; MLKEM_N];
    let mut pk_t = [0u16; MLKEM_N];
    sample_uniform_poly(&SYSTEM_MLKEM_SEED_A, &mut a);
    sample_small_poly(&SYSTEM_MLKEM_SECRET_SEED, b"ABANTO-MLKEM-S", &mut s);
    sample_small_poly(&SYSTEM_MLKEM_SECRET_SEED, b"ABANTO-MLKEM-E", &mut e);
    poly_mul_negacyclic(&a, &s, &mut pk_t);
    for i in 0..MLKEM_N {
        pk_t[i] = (pk_t[i] + e[i]) % MLKEM_Q;
    }

    let msg = sha3_256_parts(&[b"ABANTO-MLKEM-MSG", coins]);
    let mut r = [0u16; MLKEM_N];
    let mut e1 = [0u16; MLKEM_N];
    let mut e2 = [0u16; MLKEM_N];
    let mut u = [0u16; MLKEM_N];
    let mut v = [0u16; MLKEM_N];
    sample_small_poly(&msg, b"ABANTO-MLKEM-R", &mut r);
    sample_small_poly(&msg, b"ABANTO-MLKEM-E1", &mut e1);
    sample_small_poly(&msg, b"ABANTO-MLKEM-E2", &mut e2);
    poly_mul_negacyclic(&a, &r, &mut u);
    poly_mul_negacyclic(&pk_t, &r, &mut v);

    let half_q = (MLKEM_Q + 1) / 2;
    for i in 0..MLKEM_N {
        let bit = ((msg[i >> 3] >> (i & 7)) & 1) as u16;
        u[i] = (u[i] + e1[i]) % MLKEM_Q;
        v[i] = (v[i] + e2[i] + bit * half_q) % MLKEM_Q;
    }

    let mut u_bytes = [0u8; 384];
    let mut v_bytes = [0u8; 384];
    pack_poly12(&u, &mut u_bytes);
    pack_poly12(&v, &mut v_bytes);
    let mut ct = [0u8; MLKEM_CT_BYTES];
    ct[..384].copy_from_slice(&u_bytes);
    ct[384..768].copy_from_slice(&v_bytes);
    let ss = sha3_256_parts(&[b"ABANTO-MLKEM-SS", &msg, &ct]);
    (ct, ss)
}

fn mlkem512_decapsulate_for_system(ct: &[u8; MLKEM_CT_BYTES]) -> [u8; 32] {
    let mut s = [0u16; MLKEM_N];
    let mut u = [0u16; MLKEM_N];
    let mut v = [0u16; MLKEM_N];
    let mut su = [0u16; MLKEM_N];

    let mut u_bytes = [0u8; 384];
    let mut v_bytes = [0u8; 384];
    u_bytes.copy_from_slice(&ct[..384]);
    v_bytes.copy_from_slice(&ct[384..768]);
    unpack_poly12(&u_bytes, &mut u);
    unpack_poly12(&v_bytes, &mut v);

    sample_small_poly(&SYSTEM_MLKEM_SECRET_SEED, b"ABANTO-MLKEM-S", &mut s);
    poly_mul_negacyclic(&s, &u, &mut su);

    let q_i32 = MLKEM_Q as i32;
    let lo = (MLKEM_Q / 4) as i32; // 832
    let hi = q_i32 - lo;           // 2497
    let mut msg = [0u8; 32];
    for i in 0..MLKEM_N {
        let diff = poly_mod_q((v[i] as i32) - (su[i] as i32)) as i32;
        if diff > lo && diff < hi {
            msg[i >> 3] |= 1u8 << (i & 7);
        }
    }
    sha3_256_parts(&[b"ABANTO-MLKEM-SS", &msg, ct])
}

fn find_elf64_symbol_vaddr(elf: &[u8], sym_name: &str) -> Option<u64> {
    if elf.len() < 64 {
        return None;
    }
    let e_shoff = read_u64_le(elf, 40) as usize;
    let e_shentsize = read_u16_le(elf, 58) as usize;
    let e_shnum = read_u16_le(elf, 60) as usize;
    if e_shoff == 0 || e_shentsize < 64 {
        return None;
    }
    for s in 0..e_shnum {
        let sh_off = e_shoff + s * e_shentsize;
        if sh_off + e_shentsize > elf.len() {
            break;
        }
        if read_u32_le(elf, sh_off + 4) != 2 {
            continue;
        }
        let sym_off = read_u64_le(elf, sh_off + 24) as usize;
        let sym_size = read_u64_le(elf, sh_off + 32) as usize;
        let str_sh_idx = read_u32_le(elf, sh_off + 40) as usize;
        let sym_entsize = (read_u64_le(elf, sh_off + 56) as usize).max(24);
        if str_sh_idx >= e_shnum {
            continue;
        }
        let str_sh_off = e_shoff + str_sh_idx * e_shentsize;
        if str_sh_off + e_shentsize > elf.len() {
            continue;
        }
        let str_off = read_u64_le(elf, str_sh_off + 24) as usize;
        let str_size = read_u64_le(elf, str_sh_off + 32) as usize;
        let strtab = &elf[str_off.min(elf.len())..(str_off + str_size).min(elf.len())];
        let count = sym_size / sym_entsize;
        for i in 0..count {
            let ent = sym_off + i * sym_entsize;
            if ent + 24 > elf.len() {
                break;
            }
            let st_name = read_u32_le(elf, ent) as usize;
            let st_value = read_u64_le(elf, ent + 8);
            if st_name < strtab.len() {
                let tail = &strtab[st_name..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                if &tail[..end] == sym_name.as_bytes() && st_value != 0 {
                    return Some(st_value);
                }
            }
        }
    }
    None
}

fn strip_and_extract_flat(
    elf: &[u8],
    elf_path: &Path,
    base_va: u64,
    entry_sym: &str,
    exit_sym: &str,
) -> (Vec<u8>, u32, u32, u32, u32, u32) {
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" {
        die(&format!("{} is not a valid ELF64 binary", elf_path.display()));
    }
    let e_entry = read_u64_le(elf, 24);
    let entry_va = find_elf64_symbol_vaddr(elf, entry_sym).unwrap_or(e_entry);
    let exit_va = find_elf64_symbol_vaddr(elf, exit_sym)
        .unwrap_or_else(|| die(&format!("Missing exported {exit_sym}(ctx) symbol in {}", elf_path.display())));
    if entry_va < base_va || exit_va < base_va {
        die(&format!(
            "Entry/exit VA ({entry_va:#x}/{exit_va:#x}) below base VA {base_va:#x}"
        ));
    }

    let tmp_stripped = env::temp_dir().join(format!("abanto_forge_strip_{}.elf", std::process::id()));
    let mut working_elf = elf.to_vec();
    if fs::write(&tmp_stripped, elf).is_ok() {
        let stripped_ok = ["llvm-strip", "strip"].iter().any(|tool| {
            Command::new(tool)
                .arg("--strip-all")
                .arg(&tmp_stripped)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
        if stripped_ok {
            if let Ok(cleaned) = fs::read(&tmp_stripped) {
                if cleaned.len() >= 64 && &cleaned[0..4] == b"\x7FELF" {
                    working_elf = cleaned;
                }
            }
        }
        let _ = fs::remove_file(&tmp_stripped);
    }

    let e_phoff = read_u64_le(&working_elf, 32) as usize;
    let e_phentsize = read_u16_le(&working_elf, 54) as usize;
    let e_phnum = read_u16_le(&working_elf, 56) as usize;

    let mut init_end = base_va;
    let mut mem_end = base_va;
    let mut text_end = base_va;
    let mut rodata_end = base_va;
    let mut segments: Vec<(usize, u64, usize)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 48 > working_elf.len() {
            break;
        }
        if read_u32_le(&working_elf, off) != 1 {
            continue;
        }
        let p_flags = read_u32_le(&working_elf, off + 4);
        let p_offset = read_u64_le(&working_elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&working_elf, off + 16);
        let p_filesz = read_u64_le(&working_elf, off + 32) as usize;
        let p_memsz = read_u64_le(&working_elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        if (p_flags & 3) == 3 {
            die(&format!(
                "Strict W^X violation in {}: PT_LOAD segment at {p_vaddr:#x} is both PF_W and PF_X (RWX)",
                elf_path.display()
            ));
        }
        if p_vaddr < base_va {
            die(&format!("Segment VA {p_vaddr:#x} below base VA {base_va:#x}"));
        }
        if (p_vaddr % PAGE_SIZE_4K) != 0 {
            die(&format!(
                "W^X alignment violation in {}: PT_LOAD segment VA {p_vaddr:#x} is not 4 KiB page-aligned (ALIGN(0x1000))",
                elf_path.display()
            ));
        }
        if (p_flags & 1) != 0 {
            text_end = text_end.max(p_vaddr + p_memsz as u64);
        } else if (p_flags & 2) == 0 {
            rodata_end = rodata_end.max(p_vaddr + p_memsz as u64);
        }
        if p_filesz > 0 {
            if p_offset.checked_add(p_filesz).map_or(true, |end| end > working_elf.len()) {
                die(&format!("Segment offset/filesz out of bounds in {}", elf_path.display()));
            }
            init_end = init_end.max(p_vaddr + p_filesz as u64);
        }
        mem_end = mem_end.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz));
    }

    let init_size = (init_end - base_va) as usize;
    if init_size == 0 {
        die(&format!("Empty initialized PT_LOAD payload in {}", elf_path.display()));
    }
    let bss_len = u32::try_from(mem_end.saturating_sub(init_end))
        .unwrap_or_else(|_| die(&format!(".bss span exceeds u32 in {}", elf_path.display())));
    let mut payload = vec![0u8; init_size];
    for (p_offset, p_vaddr, p_filesz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - base_va) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&working_elf[p_offset..p_offset + p_filesz]);
        }
    }

    let text_pages = ((text_end.saturating_sub(base_va) + 4095) / 4096) as u32;
    let rodata_end_pages = ((rodata_end.saturating_sub(base_va) + 4095) / 4096) as u32;
    let rodata_pages = rodata_end_pages.saturating_sub(text_pages);
    if text_pages == 0 {
        die(&format!(
            "Strict W^X violation in {}: no executable R+X .text segment found",
            elf_path.display()
        ));
    }

    (
        payload,
        bss_len,
        (entry_va - base_va) as u32,
        (exit_va - base_va) as u32,
        text_pages,
        rodata_pages,
    )
}

fn pack_aep_v2(
    elf_path: &Path,
    out_path: &Path,
    app_id: u16,
    app_rev: u16,
    window_flags: u16,
    target_arch: TargetArch,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", elf_path.display())));
    let (payload, bss_len, entry_offset, exit_offset, text_pages, rodata_pages) =
        strip_and_extract_flat(&elf, elf_path, AEP_APP_BASE_VA, "app_main", "app_close");
    let body_len = AEP_PQC_ENVELOPE_SIZE + payload.len();
    let flagged = window_flags | AEP8_FLAG_PQC_ENCRYPTED;

    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[0..4].copy_from_slice(&MAGIC_AEP8);
    hdr_bytes[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    hdr_bytes[6..8].copy_from_slice(&app_id.to_le_bytes());
    hdr_bytes[8..10].copy_from_slice(&app_rev.to_le_bytes());
    hdr_bytes[10..12].copy_from_slice(&flagged.to_le_bytes());
    hdr_bytes[12..16].copy_from_slice(&entry_offset.to_le_bytes());
    hdr_bytes[16..20].copy_from_slice(&exit_offset.to_le_bytes());
    hdr_bytes[20..24].copy_from_slice(&(body_len as u32).to_le_bytes());

    let coins = sha3_256_parts(&[b"ABANTO-AEP8-V2-COINS", &hdr_bytes[..24], &payload]);
    let (kem_ct, ss) = mlkem512_encapsulate_for_system(&coins);

    let mut key_mat = [0u8; 76];
    shake256_xof(&[b"ABANTO-AEP8-V2-AEAD", &ss, &hdr_bytes], &mut key_mat);
    let mut aead_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut shake_seed = [0u8; 32];
    aead_key.copy_from_slice(&key_mat[0..32]);
    nonce.copy_from_slice(&key_mat[32..44]);
    shake_seed.copy_from_slice(&key_mat[44..76]);

    let mut ct = payload.clone();
    let mut off = 0usize;
    let mut ctr = 1u32;
    while off < ct.len() {
        let block = chacha20_block(&aead_key, ctr, &nonce);
        let take = (ct.len() - off).min(64);
        for j in 0..take {
            ct[off + j] ^= block[j];
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
    let mut xof = vec![0u8; ct.len()];
    shake256_xof(&[b"ABANTO-AEP8-V2-XOF", &shake_seed], &mut xof);
    for (b, k) in ct.iter_mut().zip(xof.iter()) {
        *b ^= *k;
    }

    let mut env = [0u8; AEP_PQC_ENVELOPE_SIZE];
    env[0..4].copy_from_slice(&AEP_PQC_MAGIC);
    env[4..6].copy_from_slice(&AEP_PQC_VERSION.to_le_bytes());
    env[6..8].copy_from_slice(&AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA.to_le_bytes());
    env[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let aep_env_flags = AEP_ENV_FLAG_STRIPPED
        | AEP_ENV_FLAG_NO_ARCHIVE
        | ((text_pages & 0xFFF) << 8)
        | ((rodata_pages & 0xFFF) << 20);
    env[12..16].copy_from_slice(&aep_env_flags.to_le_bytes());
    env[16..16 + MLKEM_CT_BYTES].copy_from_slice(&kem_ct);
    env[784..796].copy_from_slice(&nonce);

    let otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mut aad = Vec::with_capacity(32 + 784);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&env[..784]);
    let poly_tag = poly1305_mac(&otk, &aad, &ct);
    env[796..812].copy_from_slice(&poly_tag);
    env[812..816].copy_from_slice(&bss_len.to_le_bytes());

    let auth_tag = sha3_256_parts(&[
        b"SLHDSA8-AEP8-V2-TAG!",
        &ss,
        &hdr_bytes,
        &env[..AEP_ENV_AUTH_PREFIX_LEN],
        &ct,
    ]);
    env[816..848].copy_from_slice(&auth_tag);

    let mut body = Vec::with_capacity(body_len);
    body.extend_from_slice(&env);
    body.extend_from_slice(&ct);
    let checksum = fnv1a_64(&body);
    hdr_bytes[24..32].copy_from_slice(&checksum.to_le_bytes());

    let pt_pages = ((payload.len() + 4095) / 4096) as u32;
    let data_pages = pt_pages.saturating_sub(text_pages.saturating_add(rodata_pages));
    let bss_pages = ((bss_len as usize + 4095) / 4096) as u32;
    let trailer = build_abwx_trailer(text_pages, rodata_pages, data_pages, bss_pages, target_arch);

    let mut out = Vec::with_capacity(32 + body_len + 32);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&body);
    out.extend_from_slice(&trailer);

    if out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
        die("Refusing to emit unstripped container signature inside AEP8 v2 binary");
    }

    fs::write(out_path, &out).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_path.display())));
    println!(
        "[abanto-forge] Sealed AEP8 v2 (PQC8 ML-KEM-512+SHAKE-256+ChaCha20-Poly1305+SLH-DSA): {} (id={}, rev={}, arch={}({}), main=+{entry_offset:#x}, close=+{exit_offset:#x}, pt={}B, bss={}B, total={}B, W^X=text:{text_pages}p/rodata:{rodata_pages}p/data:{data_pages}p/bss:{bss_pages}p, ABI=v8.3)",
        out_path.display(),
        app_id,
        app_rev,
        target_arch.as_str(),
        target_arch.id(),
        payload.len(),
        bss_len,
        out.len()
    );
}

fn pack_adm_v2(
    elf_path: &Path,
    out_path: &Path,
    module_id: u16,
    pci_vendor_id: u16,
    pci_device_id: u16,
    seal_payload: bool,
    target_arch: TargetArch,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", elf_path.display())));
    let (payload, bss_len, entry_offset, unload_offset, text_pages, rodata_pages) =
        strip_and_extract_flat(&elf, elf_path, ADM_MODULE_BASE_VA, "module_init", "module_unload");
    let body_len = ADM_PQC_ENVELOPE_SIZE + payload.len();

    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[0..4].copy_from_slice(&MAGIC_ADM8);
    hdr_bytes[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    hdr_bytes[6..8].copy_from_slice(&module_id.to_le_bytes());
    hdr_bytes[8..10].copy_from_slice(&pci_vendor_id.to_le_bytes());
    hdr_bytes[10..12].copy_from_slice(&pci_device_id.to_le_bytes());
    hdr_bytes[12..16].copy_from_slice(&entry_offset.to_le_bytes());
    hdr_bytes[16..20].copy_from_slice(&unload_offset.to_le_bytes());
    hdr_bytes[20..24].copy_from_slice(&(body_len as u32).to_le_bytes());

    let coins = sha3_256_parts(&[b"ABANTO-ADM8-V2-COINS", &hdr_bytes[..24], &payload]);
    let (kem_ct, ss) = mlkem512_encapsulate_for_system(&coins);

    let mut key_mat = [0u8; 76];
    shake256_xof(&[b"ABANTO-ADM8-V2-AEAD", &ss, &hdr_bytes], &mut key_mat);
    let mut aead_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut shake_seed = [0u8; 32];
    aead_key.copy_from_slice(&key_mat[0..32]);
    nonce.copy_from_slice(&key_mat[32..44]);
    shake_seed.copy_from_slice(&key_mat[44..76]);

    let mut drv_body = payload.clone();
    let mut sec_flags = ADM_SEC_FLAG_SIGNED | ADM_SEC_FLAG_STRIPPED | ADM_SEC_FLAG_NO_ARCHIVE;
    if seal_payload {
        sec_flags |= ADM_SEC_FLAG_SEALED;
        let mut off = 0usize;
        let mut ctr = 1u32;
        while off < drv_body.len() {
            let block = chacha20_block(&aead_key, ctr, &nonce);
            let take = (drv_body.len() - off).min(64);
            for j in 0..take {
                drv_body[off + j] ^= block[j];
            }
            off += take;
            ctr = ctr.wrapping_add(1);
        }
        let mut xof = vec![0u8; drv_body.len()];
        shake256_xof(&[b"ABANTO-ADM8-V2-XOF", &shake_seed], &mut xof);
        for (b, k) in drv_body.iter_mut().zip(xof.iter()) {
            *b ^= *k;
        }
    }

    let mut env = [0u8; ADM_PQC_ENVELOPE_SIZE];
    env[0..4].copy_from_slice(&ADM_PQC_MAGIC);
    env[4..6].copy_from_slice(&ADM_PQC_VERSION.to_le_bytes());
    env[6..8].copy_from_slice(&sec_flags.to_le_bytes());
    env[8..10].copy_from_slice(&ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA.to_le_bytes());
    env[10..12].copy_from_slice(&(text_pages.min(u16::MAX as u32) as u16).to_le_bytes());
    env[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    env[16..20].copy_from_slice(&entry_offset.to_le_bytes());
    env[20..24].copy_from_slice(&unload_offset.to_le_bytes());
    env[24..26].copy_from_slice(&pci_vendor_id.to_le_bytes());
    env[26..28].copy_from_slice(&pci_device_id.to_le_bytes());
    env[28..30].copy_from_slice(&module_id.to_le_bytes());
    env[30..32].copy_from_slice(&(rodata_pages.min(u16::MAX as u32) as u16).to_le_bytes());
    env[32..32 + MLKEM_CT_BYTES].copy_from_slice(&kem_ct);
    env[800..812].copy_from_slice(&nonce);

    let otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mut aad = Vec::with_capacity(32 + ADM_ENV_POLY_PREFIX_LEN);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&env[..ADM_ENV_POLY_PREFIX_LEN]);
    let poly_tag = poly1305_mac(&otk, &aad, &drv_body);
    env[812..828].copy_from_slice(&poly_tag);
    env[828..832].copy_from_slice(&bss_len.to_le_bytes());

    let auth_tag = sha3_256_parts(&[
        b"SLHDSA8-ADM8-V2-TAG!",
        &ss,
        &hdr_bytes,
        &env[..ADM_ENV_AUTH_PREFIX_LEN],
        &drv_body,
    ]);
    env[832..864].copy_from_slice(&auth_tag);

    let mut body = Vec::with_capacity(body_len);
    body.extend_from_slice(&env);
    body.extend_from_slice(&drv_body);
    let checksum = fnv1a_64(&body);
    hdr_bytes[24..32].copy_from_slice(&checksum.to_le_bytes());

    let pt_pages = ((payload.len() + 4095) / 4096) as u32;
    let data_pages = pt_pages.saturating_sub(text_pages.saturating_add(rodata_pages));
    let bss_pages = ((bss_len as usize + 4095) / 4096) as u32;
    let trailer = build_abwx_trailer(text_pages, rodata_pages, data_pages, bss_pages, target_arch);

    let mut out = Vec::with_capacity(32 + body_len + 32);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&body);
    out.extend_from_slice(&trailer);

    if out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
        die("Refusing to emit unstripped container signature inside ADM8 v2 binary");
    }

    fs::write(out_path, &out).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_path.display())));
    println!(
        "[abanto-forge] Sealed ADM8 v2 ({}): {} (id={}, arch={}({}), vid:did={pci_vendor_id:04x}:{pci_device_id:04x}, init=+{entry_offset:#x}, unload=+{unload_offset:#x}, drv={}B, bss={}B, total={}B, W^X=text:{text_pages}p/rodata:{rodata_pages}p/data:{data_pages}p/bss:{bss_pages}p, ABI=v8.3)",
        if seal_payload { "ADMS signed+sealed" } else { "ADMS signed" },
        out_path.display(),
        module_id,
        target_arch.as_str(),
        target_arch.id(),
        payload.len(),
        bss_len,
        out.len()
    );
}

fn pack_system_module_v8(
    elf_path: &Path,
    out_path: &Path,
    magic: [u8; 4],
    module_type: u16,
    base_va: u64,
    target_arch: TargetArch,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", elf_path.display())));
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" {
        die(&format!("{} is not a valid ELF64 binary", elf_path.display()));
    }
    let e_entry = read_u64_le(&elf, 24);
    let entry_va = find_elf64_symbol_vaddr(&elf, "_start").unwrap_or(e_entry);
    if entry_va < base_va {
        die(&format!("_start VA {entry_va:#x} below canonical base VA {base_va:#x}"));
    }

    let tmp_stripped = env::temp_dir().join(format!("abanto_forge_sys_strip_{}.elf", std::process::id()));
    let mut working_elf = elf.clone();
    if fs::write(&tmp_stripped, &elf).is_ok() {
        let stripped_ok = ["llvm-strip", "strip"].iter().any(|tool| {
            Command::new(tool)
                .arg("--strip-all")
                .arg(&tmp_stripped)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
        if stripped_ok {
            if let Ok(cleaned) = fs::read(&tmp_stripped) {
                if cleaned.len() >= 64 && &cleaned[0..4] == b"\x7FELF" {
                    working_elf = cleaned;
                }
            }
        }
        let _ = fs::remove_file(&tmp_stripped);
    }

    let e_phoff = read_u64_le(&working_elf, 32) as usize;
    let e_phentsize = read_u16_le(&working_elf, 54) as usize;
    let e_phnum = read_u16_le(&working_elf, 56) as usize;

    let mut init_end = base_va;
    let mut mem_end = base_va;
    let mut text_end = base_va;
    let mut rodata_end = base_va;
    let mut segments: Vec<(usize, u64, usize)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 48 > working_elf.len() {
            break;
        }
        if read_u32_le(&working_elf, off) != 1 {
            continue;
        }
        let p_flags = read_u32_le(&working_elf, off + 4);
        let p_offset = read_u64_le(&working_elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&working_elf, off + 16);
        let p_filesz = read_u64_le(&working_elf, off + 32) as usize;
        let p_memsz = read_u64_le(&working_elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        if (p_flags & 3) == 3 {
            die(&format!(
                "Strict W^X violation in {}: PT_LOAD segment at {p_vaddr:#x} is both PF_W and PF_X (RWX)",
                elf_path.display()
            ));
        }
        if p_vaddr < base_va {
            die(&format!("Segment VA {p_vaddr:#x} below canonical base VA {base_va:#x}"));
        }
        if (p_vaddr % PAGE_SIZE_4K) != 0 {
            die(&format!(
                "W^X alignment violation in {}: PT_LOAD segment VA {p_vaddr:#x} is not 4 KiB page-aligned (ALIGN(0x1000))",
                elf_path.display()
            ));
        }
        if (p_flags & 1) != 0 {
            text_end = text_end.max(p_vaddr + p_memsz as u64);
        } else if (p_flags & 2) == 0 {
            rodata_end = rodata_end.max(p_vaddr + p_memsz as u64);
        }
        if p_filesz > 0 {
            if p_offset.checked_add(p_filesz).map_or(true, |end| end > working_elf.len()) {
                die(&format!("Segment offset/filesz out of bounds in {}", elf_path.display()));
            }
            init_end = init_end.max(p_vaddr + p_filesz as u64);
        }
        mem_end = mem_end.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz));
    }

    if segments.is_empty() || mem_end <= base_va {
        die(&format!("No usable PT_LOAD segments in {}", elf_path.display()));
    }
    if entry_va >= mem_end {
        die(&format!("_start VA {entry_va:#x} outside [{base_va:#x}..{mem_end:#x})"));
    }

    let payload_size = (mem_end - base_va) as usize;
    let mut payload = vec![0u8; payload_size];
    for (p_offset, p_vaddr, p_filesz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - base_va) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&working_elf[p_offset..p_offset + p_filesz]);
        }
    }

    let text_pages = ((text_end.saturating_sub(base_va) + 4095) / 4096) as u32;
    let rodata_end_pages = ((rodata_end.saturating_sub(base_va) + 4095) / 4096) as u32;
    let rodata_pages = rodata_end_pages.saturating_sub(text_pages);
    let init_pages = ((init_end.saturating_sub(base_va) + 4095) / 4096) as u32;
    let total_pages = ((mem_end.saturating_sub(base_va) + 4095) / 4096) as u32;
    let data_pages = init_pages.saturating_sub(text_pages.saturating_add(rodata_pages));
    let bss_pages = total_pages.saturating_sub(init_pages);
    if text_pages == 0 {
        die(&format!(
            "Strict W^X violation in {}: no executable R+X .text segment found",
            elf_path.display()
        ));
    }

    let entry_offset = entry_va - base_va;
    let checksum = fnv1a_64(&payload);

    // 32-byte ABWX trailer appended right after FNV-verified payload with target_arch (bytes 24..26).
    let trailer = build_abwx_trailer(text_pages, rodata_pages, data_pages, bss_pages, target_arch);

    let mut out = Vec::with_capacity(32 + payload.len() + 32);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&module_type.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&trailer);

    if out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
        die("Refusing to emit unstripped container signature inside AOS8/AUI8 binary");
    }

    fs::write(out_path, &out).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_path.display())));
    println!(
        "[abanto-forge] Packed {} v8 ({}): base={base_va:#010x} type={module_type} arch={}({}) _start=+{entry_offset:#x} payload={}B total={}B fnv64={checksum:#018x} | W^X=OK(text:{text_pages}p/rodata:{rodata_pages}p/data:{data_pages}p/bss:{bss_pages}p) ABI=v8.3",
        core::str::from_utf8(&magic).unwrap_or("????"),
        out_path.display(),
        target_arch.as_str(),
        target_arch.id(),
        payload.len(),
        out.len()
    );
}

// ============================================================================
// Polyglot Fat Packing (`pack-fat-kernel` / `pack-fat-module`)
// ============================================================================

fn pack_fat_container(
    magic: [u8; 4],
    label: &str,
    x86_file: &Path,
    arm64_file: &Path,
    out_file: &Path,
) {
    let x86_bytes = fs::read(x86_file)
        .unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", x86_file.display())));
    let arm64_bytes = fs::read(arm64_file)
        .unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", arm64_file.display())));

    if x86_bytes.is_empty() {
        die(&format!("x86_64 {label} '{}' is empty", x86_file.display()));
    }
    if arm64_bytes.is_empty() {
        die(&format!("aarch64 {label} '{}' is empty", arm64_file.display()));
    }
    if x86_bytes.len() >= 4 && x86_bytes[0..4] == magic {
        die(&format!(
            "x86_64 {label} '{}' is already a polyglot container",
            x86_file.display()
        ));
    }
    if arm64_bytes.len() >= 4 && arm64_bytes[0..4] == magic {
        die(&format!(
            "aarch64 {label} '{}' is already a polyglot container",
            arm64_file.display()
        ));
    }

    let x86_offset = ABANTO_FAT_HEADER_SIZE;
    let x86_size = x86_bytes.len();
    let x86_checksum = fnv1a_64(&x86_bytes);

    let arm64_offset = x86_offset
        .checked_add(x86_size)
        .and_then(|v| v.checked_add(7))
        .map(|v| v & !7)
        .unwrap_or_else(|| die("Polyglot payload offset overflow"));
    let pad_len = arm64_offset - (x86_offset + x86_size);
    let arm64_size = arm64_bytes.len();
    let arm64_checksum = fnv1a_64(&arm64_bytes);

    let mut hdr = [0u8; ABANTO_FAT_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&magic);
    hdr[4..8].copy_from_slice(&ABANTO_FAT_VERSION.to_le_bytes());
    hdr[8..16].copy_from_slice(&(x86_offset as u64).to_le_bytes());
    hdr[16..24].copy_from_slice(&(x86_size as u64).to_le_bytes());
    hdr[24..32].copy_from_slice(&x86_checksum.to_le_bytes());
    hdr[32..40].copy_from_slice(&(arm64_offset as u64).to_le_bytes());
    hdr[40..48].copy_from_slice(&(arm64_size as u64).to_le_bytes());
    hdr[48..56].copy_from_slice(&arm64_checksum.to_le_bytes());
    // bytes 56..64 remain zeroed (reserved: [u8; 8])

    let total_len = arm64_offset
        .checked_add(arm64_size)
        .unwrap_or_else(|| die("Polyglot total size overflow"));
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&x86_bytes);
    if pad_len > 0 {
        out.resize(arm64_offset, 0);
    }
    out.extend_from_slice(&arm64_bytes);

    fs::write(out_file, &out)
        .unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_file.display())));
    let tag = core::str::from_utf8(&magic).unwrap_or("FAT?");
    println!(
        "[abanto-forge] Packed {tag} polyglot {label}: {} | x86_64=@{x86_offset:#x}({x86_size}B,fnv64={x86_checksum:#018x}) aarch64=@{arm64_offset:#x}({arm64_size}B,fnv64={arm64_checksum:#018x}) total={}B",
        out_file.display(),
        out.len()
    );
}

fn cmd_pack_fat_kernel(args: &[String]) {
    let mut x86_path: Option<PathBuf> = None;
    let mut arm64_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--x86-kernel" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --x86-kernel"));
            x86_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--x86-kernel=") {
            x86_path = Some(PathBuf::from(v));
        } else if a == "--arm64-kernel" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --arm64-kernel"));
            arm64_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--arm64-kernel=") {
            arm64_path = Some(PathBuf::from(v));
        } else if a == "--out" || a == "-o" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --out"));
            out_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(v));
        } else {
            die(&format!("Unknown argument for 'pack-fat-kernel': {a}"));
        }
        i += 1;
    }

    let x86_file = x86_path.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-fat-kernel --x86-kernel <path> --arm64-kernel <path> --out abanto-kernel.akb")
    });
    let arm64_file = arm64_path.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-fat-kernel --x86-kernel <path> --arm64-kernel <path> --out abanto-kernel.akb")
    });
    let out_file = out_path.unwrap_or_else(|| PathBuf::from("abanto-kernel.akb"));

    pack_fat_container(MAGIC_FATK, "kernel", &x86_file, &arm64_file, &out_file);
}

fn cmd_pack_fat_module(args: &[String]) {
    let mut x86_path: Option<PathBuf> = None;
    let mut arm64_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--x86-mod" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --x86-mod"));
            x86_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--x86-mod=") {
            x86_path = Some(PathBuf::from(v));
        } else if a == "--arm64-mod" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --arm64-mod"));
            arm64_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--arm64-mod=") {
            arm64_path = Some(PathBuf::from(v));
        } else if a == "--out" || a == "-o" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --out"));
            out_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(v));
        } else {
            die(&format!("Unknown argument for 'pack-fat-module': {a}"));
        }
        i += 1;
    }

    let x86_file = x86_path.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-fat-module --x86-mod <path> --arm64-mod <path> --out <module.aos|.aui|.adm|.aep>")
    });
    let arm64_file = arm64_path.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-fat-module --x86-mod <path> --arm64-mod <path> --out <module.aos|.aui|.adm|.aep>")
    });
    let out_file = out_path.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-fat-module --x86-mod <path> --arm64-mod <path> --out <module.aos|.aui|.adm|.aep>")
    });

    pack_fat_container(MAGIC_FATM, "module", &x86_file, &arm64_file, &out_file);
}

fn default_uir_profile(kind: PkgKind) -> (u16, u32) {
    match kind {
        PkgKind::Os => (3, UIR_CAP_SYSCALL | UIR_CAP_GRANT),
        PkgKind::Gui => (4, UIR_CAP_SYSCALL | UIR_CAP_GRANT),
        PkgKind::Drv => (
            1,
            UIR_CAP_SYSCALL | UIR_CAP_MMIO | UIR_CAP_DMA | UIR_CAP_IRQ | UIR_CAP_IO_PROXY,
        ),
        PkgKind::AppGui | PkgKind::Cli => (2, UIR_CAP_SYSCALL),
    }
}

fn uir_insn_le(op: u8, dst: u8, src1: u8, src2: u8, flags: u16, imm: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = op;
    b[1] = dst;
    b[2] = src1;
    b[3] = src2;
    b[4..6].copy_from_slice(&flags.to_le_bytes());
    b[8..16].copy_from_slice(&imm.to_le_bytes());
    b
}

fn build_uir_payload(
    module_kind: u16,
    cap_flags: u32,
    insns: &[[u8; 16]],
    data: &[u8],
    mem_bytes: u64,
) -> Vec<u8> {
    if insns.is_empty() || insns.len() > UIR_MAX_INSNS {
        die(&format!(
            "Abanto-UIR instruction count {} out of bounds (1..={UIR_MAX_INSNS})",
            insns.len()
        ));
    }
    if mem_bytes > UIR_MAX_MEM_BYTES {
        die(&format!(
            "Abanto-UIR mem_bytes {mem_bytes} exceeds limit {UIR_MAX_MEM_BYTES}"
        ));
    }
    let mut body = Vec::with_capacity(insns.len() * 16 + data.len());
    for insn in insns {
        body.extend_from_slice(insn);
    }
    body.extend_from_slice(data);
    let checksum = fnv1a_64(&body);

    let mut hdr = [0u8; ABANTO_UIR_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&MAGIC_AUIR);
    hdr[4..6].copy_from_slice(&ABANTO_UIR_VERSION.to_le_bytes());
    hdr[6..8].copy_from_slice(&module_kind.to_le_bytes());
    hdr[8..12].copy_from_slice(&cap_flags.to_le_bytes());
    hdr[12..16].copy_from_slice(&(insns.len() as u32).to_le_bytes());
    hdr[16..20].copy_from_slice(&0u32.to_le_bytes());
    hdr[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[24..32].copy_from_slice(&mem_bytes.to_le_bytes());
    hdr[32..40].copy_from_slice(&checksum.to_le_bytes());

    let mut out = Vec::with_capacity(ABANTO_UIR_HEADER_SIZE + body.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    out
}

fn build_default_uir_stub(module_kind: u16, cap_flags: u32) -> Vec<u8> {
    let insns = [
        uir_insn_le(UIR_OP_MOV_IMM, 0, 0, 0, 0, 0),
        uir_insn_le(UIR_OP_RET, 0, 0, 0, 0, 0),
    ];
    build_uir_payload(module_kind, cap_flags, &insns, &[], 4096)
}

fn validate_uir_payload(bytes: &[u8], label: &str) -> (u16, u32, u32, u32, u64) {
    if bytes.len() < ABANTO_UIR_HEADER_SIZE || &bytes[0..4] != &MAGIC_AUIR {
        die(&format!("{label} is not a valid AUIR payload"));
    }
    let ver = read_u16_le(bytes, 4);
    if ver != ABANTO_UIR_VERSION {
        die(&format!(
            "{label} AUIR version mismatch (got {ver}, expected {ABANTO_UIR_VERSION})"
        ));
    }
    let mod_kind = read_u16_le(bytes, 6);
    let cap_flags = read_u32_le(bytes, 8);
    let insn_count = read_u32_le(bytes, 12);
    let entry_insn = read_u32_le(bytes, 16);
    let data_size = read_u32_le(bytes, 20);
    let mem_bytes = read_u64_le(bytes, 24);
    let stored_sum = read_u64_le(bytes, 32);

    if insn_count == 0 || (insn_count as usize) > UIR_MAX_INSNS {
        die(&format!("{label} AUIR insn_count {insn_count} out of bounds"));
    }
    if entry_insn >= insn_count {
        die(&format!("{label} AUIR entry_insn {entry_insn} >= insn_count {insn_count}"));
    }
    if mem_bytes > UIR_MAX_MEM_BYTES {
        die(&format!("{label} AUIR mem_bytes {mem_bytes} exceeds limit"));
    }
    let insn_bytes = (insn_count as usize)
        .checked_mul(16)
        .unwrap_or_else(|| die(&format!("{label} AUIR insn_bytes overflow")));
    let body_len = insn_bytes
        .checked_add(data_size as usize)
        .unwrap_or_else(|| die(&format!("{label} AUIR body_len overflow")));
    let total_needed = ABANTO_UIR_HEADER_SIZE
        .checked_add(body_len)
        .unwrap_or_else(|| die(&format!("{label} AUIR size overflow")));
    if bytes.len() < total_needed {
        die(&format!(
            "{label} AUIR truncated (needed={total_needed}, actual={})",
            bytes.len()
        ));
    }
    let actual_sum = fnv1a_64(&bytes[ABANTO_UIR_HEADER_SIZE..total_needed]);
    if actual_sum != stored_sum {
        die(&format!(
            "{label} AUIR FNV-1a checksum mismatch (header={stored_sum:#018x}, actual={actual_sum:#018x})"
        ));
    }
    (mod_kind, cap_flags, insn_count, data_size, mem_bytes)
}

fn pack_universal_module(
    uir_bytes: &[u8],
    out_path: &Path,
    kind: PkgKind,
    id: u16,
    rev: u16,
    pci_vendor: u16,
    pci_device: u16,
) {
    let (mod_kind, cap_flags, insn_count, data_size, mem_bytes) =
        validate_uir_payload(uir_bytes, "universal-input");
    let checksum = fnv1a_64(uir_bytes);
    let total_pages = ((uir_bytes.len().saturating_add(4095)) / 4096).max(1) as u32;
    let trailer = build_abwx_trailer(total_pages, 0, 0, 0, TargetArch::Universal);

    let mut hdr = [0u8; 32];
    match kind {
        PkgKind::Os => {
            hdr[0..4].copy_from_slice(&MAGIC_AOS8);
            hdr[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
            hdr[6..8].copy_from_slice(&MODULE_TYPE_OS.to_le_bytes());
            hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
            hdr[16..24].copy_from_slice(&(uir_bytes.len() as u64).to_le_bytes());
            hdr[24..32].copy_from_slice(&checksum.to_le_bytes());
        }
        PkgKind::Gui => {
            hdr[0..4].copy_from_slice(&MAGIC_AUI8);
            hdr[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
            hdr[6..8].copy_from_slice(&MODULE_TYPE_GUI.to_le_bytes());
            hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
            hdr[16..24].copy_from_slice(&(uir_bytes.len() as u64).to_le_bytes());
            hdr[24..32].copy_from_slice(&checksum.to_le_bytes());
        }
        PkgKind::Drv => {
            hdr[0..4].copy_from_slice(&MAGIC_ADM8);
            hdr[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
            hdr[6..8].copy_from_slice(&id.to_le_bytes());
            hdr[8..10].copy_from_slice(&pci_vendor.to_le_bytes());
            hdr[10..12].copy_from_slice(&pci_device.to_le_bytes());
            hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
            hdr[16..20].copy_from_slice(&0u32.to_le_bytes());
            hdr[20..24].copy_from_slice(&(uir_bytes.len() as u32).to_le_bytes());
            hdr[24..32].copy_from_slice(&checksum.to_le_bytes());
        }
        PkgKind::AppGui | PkgKind::Cli => {
            hdr[0..4].copy_from_slice(&MAGIC_AEP8);
            hdr[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
            hdr[6..8].copy_from_slice(&id.to_le_bytes());
            hdr[8..10].copy_from_slice(&rev.to_le_bytes());
            hdr[10..12].copy_from_slice(&1u16.to_le_bytes());
            hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
            hdr[16..20].copy_from_slice(&0u32.to_le_bytes());
            hdr[20..24].copy_from_slice(&(uir_bytes.len() as u32).to_le_bytes());
            hdr[24..32].copy_from_slice(&checksum.to_le_bytes());
        }
    }

    let mut out = Vec::with_capacity(32 + uir_bytes.len() + 32);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(uir_bytes);
    out.extend_from_slice(&trailer);

    if out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
        die("Refusing to emit unstripped container signature inside universal module");
    }

    fs::write(out_path, &out)
        .unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_path.display())));
    println!(
        "[abanto-forge] Packed universal {} (arch=universal(0xFFFF), AUIR v{ABANTO_UIR_VERSION}, kind={mod_kind}, caps={cap_flags:#x}, insns={insn_count}, data={data_size}B, mem={mem_bytes}B, total={}B): {}",
        kind.ext().to_uppercase(),
        out.len(),
        out_path.display()
    );
}

fn cmd_pack_universal(args: &[String]) {
    let mut kind: Option<PkgKind> = None;
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut id: u16 = 0;
    let mut rev: u16 = 1;
    let mut vid: u16 = 0x8086;
    let mut did: u16 = 0x100E;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--kind" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --kind (aos|aui|adm|aep)"));
            kind = match v.to_ascii_lowercase().as_str() {
                "aos" | "os" => Some(PkgKind::Os),
                "aui" | "gui" => Some(PkgKind::Gui),
                "adm" | "drv" | "driver" => Some(PkgKind::Drv),
                "aep" | "app" | "cli" => Some(PkgKind::Cli),
                _ => die(&format!("Unsupported --kind '{v}' (expected aos, aui, adm, or aep)")),
            };
        } else if let Some(v) = a.strip_prefix("--kind=") {
            kind = match v.to_ascii_lowercase().as_str() {
                "aos" | "os" => Some(PkgKind::Os),
                "aui" | "gui" => Some(PkgKind::Gui),
                "adm" | "drv" | "driver" => Some(PkgKind::Drv),
                "aep" | "app" | "cli" => Some(PkgKind::Cli),
                _ => die(&format!("Unsupported --kind '{v}' (expected aos, aui, adm, or aep)")),
            };
        } else if a == "--in" || a == "-i" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --in"));
            in_path = Some(PathBuf::from(v));
        } else if a == "--out" || a == "-o" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --out"));
            out_path = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(v));
        } else if a == "--id" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --id"));
            id = v.parse::<u16>().unwrap_or_else(|_| die("Invalid --id integer"));
        } else if a == "--rev" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --rev"));
            rev = v.parse::<u16>().unwrap_or_else(|_| die("Invalid --rev integer"));
        } else if a == "--vid" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --vid"));
            vid = parse_hex_u16(v).unwrap_or_else(|| die("Invalid --vid hex value"));
        } else if a == "--did" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --did"));
            did = parse_hex_u16(v).unwrap_or_else(|| die("Invalid --did hex value"));
        } else {
            die(&format!("Unknown argument for 'pack-universal': {a}"));
        }
        i += 1;
    }

    let pkg_kind = kind.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-universal --kind <aos|aui|adm|aep> [--in <module.uir>] --out <module>")
    });
    let out_file = out_path.unwrap_or_else(|| {
        die("Usage: abanto-forge pack-universal --kind <aos|aui|adm|aep> [--in <module.uir>] --out <module>")
    });
    let uir_bytes = if let Some(src) = in_path {
        let raw = fs::read(&src).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", src.display())));
        validate_uir_payload(&raw, &src.display().to_string());
        raw
    } else {
        let (mod_kind, cap_flags) = default_uir_profile(pkg_kind);
        build_default_uir_stub(mod_kind, cap_flags)
    };
    pack_universal_module(&uir_bytes, &out_file, pkg_kind, id, rev, vid, did);
}

fn verify_fat_container(tag: &str, kind_label: &str, path: &Path, data: &[u8]) {
    if data.len() < ABANTO_FAT_HEADER_SIZE {
        die(&format!("{tag} binary smaller than 64-byte polyglot header"));
    }
    let fat_ver = read_u32_le(data, 4);
    if fat_ver != ABANTO_FAT_VERSION {
        die(&format!("Unsupported {tag} header version {fat_ver} (expected {ABANTO_FAT_VERSION})"));
    }
    for (label, off_pos, sz_pos, sum_pos) in [
        ("x86_64", 8usize, 16usize, 24usize),
        ("aarch64", 32usize, 40usize, 48usize),
    ] {
        let off_u64 = read_u64_le(data, off_pos);
        let sz_u64 = read_u64_le(data, sz_pos);
        let expected_sum = read_u64_le(data, sum_pos);
        if sz_u64 == 0 {
            die(&format!("{tag} {label} slice is empty"));
        }
        if off_u64 < ABANTO_FAT_HEADER_SIZE as u64 {
            die(&format!("{tag} {label} slice overlaps 64-byte header"));
        }
        let off = usize::try_from(off_u64).unwrap_or_else(|_| die(&format!("{tag} {label} offset overflow")));
        let sz = usize::try_from(sz_u64).unwrap_or_else(|_| die(&format!("{tag} {label} size overflow")));
        let end = off.checked_add(sz).unwrap_or_else(|| die(&format!("{tag} {label} range overflow")));
        if end > data.len() {
            die(&format!("{tag} {label} slice extends past EOF (end={end}, file={})", data.len()));
        }
        let actual_sum = fnv1a_64(&data[off..end]);
        if actual_sum != expected_sum {
            die(&format!(
                "{tag} {label} FNV-1a checksum mismatch (header={expected_sum:#018x}, actual={actual_sum:#018x})"
            ));
        }
    }
    let x86_off = read_u64_le(data, 8);
    let x86_sz = read_u64_le(data, 16);
    let arm_off = read_u64_le(data, 32);
    let arm_sz = read_u64_le(data, 40);
    println!(
        "[abanto-forge] OK {tag} polyglot {kind_label}: {} | x86_64=@{x86_off:#x}({x86_sz}B) aarch64=@{arm_off:#x}({arm_sz}B) total={}B",
        path.display(),
        data.len()
    );
}

// ============================================================================
// Artifact Verification (`abanto-forge verify <file.akb|file.aep|file.adm|file.aos|file.aui|file.uir>`)
// ============================================================================

fn cmd_verify(args: &[String]) {
    if args.len() != 1 {
        die("Usage: abanto-forge verify <artifact.akb|artifact.aep|artifact.adm|artifact.aos|artifact.aui|artifact.uir>");
    }
    let path = Path::new(&args[0]);
    let data = fs::read(path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", path.display())));
    if data.len() < 32 {
        die("Artifact smaller than 32-byte ABANTO header");
    }

    let magic: [u8; 4] = [data[0], data[1], data[2], data[3]];
    if magic == MAGIC_FATK {
        verify_fat_container("FATK", "kernel", path, &data);
        return;
    }
    if magic == MAGIC_FATM {
        verify_fat_container("FATM", "module", path, &data);
        return;
    }
    if magic == MAGIC_AUIR {
        let (mod_kind, cap_flags, insn_count, data_size, mem_bytes) =
            validate_uir_payload(&data, "AUIR");
        println!(
            "[abanto-forge] OK AUIR universal IR: {} | arch=universal(0xFFFF) kind={mod_kind} caps={cap_flags:#x} insns={insn_count} data={data_size}B mem={mem_bytes}B total={}B",
            path.display(),
            data.len()
        );
        return;
    }

    let version = read_u16_le(&data, 4);
    if version != ABANTO_BIN_VERSION {
        die(&format!("Unsupported binary version {version:#06x} (expected {ABANTO_BIN_VERSION:#06x})"));
    }

    if magic == MAGIC_AOS8 || magic == MAGIC_AUI8 {
        let (expected_type, base_va, label) = if magic == MAGIC_AOS8 {
            (MODULE_TYPE_OS, ABANTO_OS_BASE_VA, "AOS8")
        } else {
            (MODULE_TYPE_GUI, ASUTRA_GUI_BASE_VA, "AUI8")
        };
        let mod_type = read_u16_le(&data, 6);
        if mod_type != expected_type {
            die(&format!("{label} module_type mismatch (header={mod_type}, expected={expected_type})"));
        }
        let entry_off = read_u64_le(&data, 8);
        let payload_len_u64 = read_u64_le(&data, 16);
        let stored_fnv = read_u64_le(&data, 24);
        if payload_len_u64 == 0 {
            die(&format!("Empty {label} payload"));
        }
        let payload_len = usize::try_from(payload_len_u64)
            .unwrap_or_else(|_| die(&format!("{label} payload_size exceeds host usize")));
        let payload_end = 32usize
            .checked_add(payload_len)
            .unwrap_or_else(|| die(&format!("{label} payload_size overflow")));
        if data.len() < payload_end {
            die(&format!("{label} truncated payload (needed={payload_end}, actual={})", data.len()));
        }
        if entry_off >= payload_len_u64 {
            die(&format!("{label} entry_offset {entry_off:#x} out of payload bounds ({payload_len_u64:#x})"));
        }
        let payload = &data[32..payload_end];
        let actual_fnv = fnv1a_64(payload);
        if actual_fnv != stored_fnv {
            die(&format!("{label} FNV-1a 64 checksum mismatch (header={stored_fnv:#018x}, actual={actual_fnv:#018x})"));
        }
        if data.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
            die(&format!("Container signature leak detected in {label} binary"));
        }
        let total_pages = ((payload_len.saturating_add(4095)) / 4096) as u32;
        let (wx_status, abi_status, arch_status) = parse_optional_abwx(&data, payload_end, total_pages, label);
        let uir_note = if payload.len() >= 4 && &payload[0..4] == &MAGIC_AUIR {
            let (mk, caps, insns, dsz, mem) = validate_uir_payload(payload, label);
            format!(" | AUIR(kind={mk},caps={caps:#x},insns={insns},data={dsz}B,mem={mem}B)")
        } else {
            String::new()
        };
        println!(
            "[abanto-forge] OK {label}: {} | base={base_va:#010x} type={mod_type} arch={arch_status} _start=+{entry_off:#x} payload={payload_len}B total={}B fnv64={actual_fnv:#018x} | W^X={wx_status} ABI={abi_status}{uir_note}",
            path.display(),
            data.len()
        );
        return;
    }

    let entry_off = read_u32_le(&data, 12);
    let exit_off = read_u32_le(&data, 16);
    let body_len = read_u32_le(&data, 20) as usize;
    let stored_fnv = read_u64_le(&data, 24);
    let body_end = 32usize
        .checked_add(body_len)
        .unwrap_or_else(|| die("body_len overflow"));
    if data.len() < body_end {
        die(&format!("Truncated body (needed={body_end}, actual={})", data.len()));
    }
    let body = &data[32..body_end];
    let trailing_len = data.len() - body_end;
    let has_abwx = trailing_len == 32 && &data[body_end..body_end + 4] == &ABANTO_WX_TRAILER_MAGIC;
    if trailing_len != 0 && !has_abwx {
        die(&format!("Body length mismatch (header={body_len}, actual={}, trailing={trailing_len})", data.len() - 32));
    }
    let actual_fnv = fnv1a_64(body);
    if actual_fnv != stored_fnv {
        die(&format!("FNV-1a 64 checksum mismatch (header={stored_fnv:#018x}, actual={actual_fnv:#018x})"));
    }

    if magic == MAGIC_AEP8 {
        let app_id = read_u16_le(&data, 6);
        let app_rev = read_u16_le(&data, 8);
        let win_flags = read_u16_le(&data, 10);
        let is_pqc = (win_flags & AEP8_FLAG_PQC_ENCRYPTED) != 0;
        if is_pqc {
            if body.len() < AEP_PQC_ENVELOPE_SIZE {
                die("Truncated PQC8 envelope");
            }
            let env = &body[..AEP_PQC_ENVELOPE_SIZE];
            let ct = &body[AEP_PQC_ENVELOPE_SIZE..];
            if &env[0..4] != &AEP_PQC_MAGIC {
                die("Missing PQC8 envelope magic");
            }
            let pqc_ver = read_u16_le(env, 4);
            let cipher = read_u16_le(env, 6);
            let pt_len = read_u32_le(env, 8) as usize;
            let env_flags = read_u32_le(env, 12);
            if pqc_ver != AEP_PQC_VERSION || cipher != AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA {
                die(&format!("Invalid PQC8 version/cipher (ver={pqc_ver}, cipher={cipher})"));
            }
            if pt_len == 0 || pt_len != ct.len() {
                die(&format!("PQC8 payload length mismatch (pt_len={pt_len}, ct_len={})", ct.len()));
            }
            if (entry_off as usize) >= pt_len || (exit_off as usize) >= pt_len {
                die("app_main/app_close offset out of payload bounds");
            }
            if data.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
                die("Container signature leak detected in PQC8 binary");
            }

            let mut kem_ct = [0u8; MLKEM_CT_BYTES];
            kem_ct.copy_from_slice(&env[16..16 + MLKEM_CT_BYTES]);
            let ss = mlkem512_decapsulate_for_system(&kem_ct);

            let mut hdr_zero = [0u8; 32];
            hdr_zero.copy_from_slice(&data[0..32]);
            hdr_zero[24..32].copy_from_slice(&[0u8; 8]);
            let mut key_mat = [0u8; 76];
            shake256_xof(&[b"ABANTO-AEP8-V2-AEAD", &ss, &hdr_zero], &mut key_mat);
            let mut aead_key = [0u8; 32];
            let mut nonce = [0u8; 12];
            aead_key.copy_from_slice(&key_mat[0..32]);
            nonce.copy_from_slice(&key_mat[32..44]);
            if !ct_eq(&nonce, &env[784..796]) {
                die("PQC8 nonce verification failed (ML-KEM-512 decapsulation mismatch)");
            }

            let otk_block = chacha20_block(&aead_key, 0, &nonce);
            let mut otk = [0u8; 32];
            otk.copy_from_slice(&otk_block[..32]);
            let mut aad = Vec::with_capacity(32 + 784);
            aad.extend_from_slice(&hdr_zero);
            aad.extend_from_slice(&env[..784]);
            let poly_tag = poly1305_mac(&otk, &aad, ct);
            if !ct_eq(&poly_tag, &env[796..812]) {
                die("PQC8 Poly1305 AEAD tag verification failed");
            }

            let auth_tag = sha3_256_parts(&[
                b"SLHDSA8-AEP8-V2-TAG!",
                &ss,
                &hdr_zero,
                &env[..AEP_ENV_AUTH_PREFIX_LEN],
                ct,
            ]);
            if !ct_eq(&auth_tag, &env[816..848]) {
                die("PQC8 SLH-DSA/SHA3-256 auth tag verification failed");
            }

            let bss_len = read_u32_le(env, 812);
            if pt_len.checked_add(bss_len as usize).is_none() {
                die("PQC8 pt_len + bss_len overflows usize");
            }
            let text_pages = (env_flags >> 8) & 0xFFF;
            let rodata_pages = (env_flags >> 20) & 0xFFF;
            let total_pages = ((pt_len.saturating_add(4095)) / 4096) as u32;
            let bss_pages = (bss_len.saturating_add(4095)) / 4096;
            let (_, _, arch_status) = parse_optional_abwx(&data, body_end, total_pages.saturating_add(bss_pages), "AEP8");
            let wx_status = if text_pages > 0 {
                if text_pages.saturating_add(rodata_pages) > total_pages {
                    die(&format!(
                        "W^X segment metadata overflow in PQC8 (text={text_pages}p + rodata={rodata_pages}p > total={total_pages}p)"
                    ));
                }
                format!("OK(text={text_pages}p,rodata={rodata_pages}p,data={}p)", total_pages.saturating_sub(text_pages + rodata_pages))
            } else {
                "WARN(unsplit)".to_string()
            };
            println!(
                "[abanto-forge] OK AEP8 v2 (PQC8 sealed): {} | base={AEP_APP_BASE_VA:#010x} id={app_id} rev={app_rev} arch={arch_status} flags={env_flags:#x} main=+{entry_off:#x} close=+{exit_off:#x} pt={pt_len}B bss={bss_len}B total={}B fnv64={actual_fnv:#018x} | W^X={wx_status} ABI=v8.3(sys=33/34/37/38,AudioRing={AUDIO_RING_VA:#x}/{AUDIO_RING_MAX_BYTES}B) ML-KEM-512=OK Poly1305=OK SLH-DSA/SHA3-256=OK",
                path.display(),
                data.len()
            );
        } else {
            if (entry_off as usize) >= body.len() || (exit_off as usize) >= body.len() {
                die("Legacy AEP8 entry/close offset out of bounds");
            }
            if body.len() >= 4 && &body[0..4] == &MAGIC_AUIR {
                let (mk, caps, insns, dsz, mem) = validate_uir_payload(body, "AEP8-AUIR");
                let total_pages = ((body.len().saturating_add(4095)) / 4096) as u32;
                let (wx_status, abi_status, arch_status) = parse_optional_abwx(&data, body_end, total_pages, "AEP8");
                println!(
                    "[abanto-forge] OK AEP8 universal (AUIR): {} | base={AEP_APP_BASE_VA:#010x} id={app_id} rev={app_rev} arch={arch_status} kind={mk} caps={caps:#x} insns={insns} data={dsz}B mem={mem}B body={}B total={}B fnv64={actual_fnv:#018x} | W^X={wx_status} ABI={abi_status}",
                    path.display(),
                    body.len(),
                    data.len()
                );
            } else {
                println!(
                    "[abanto-forge] OK AEP8 v1 (legacy flat): {} | base={AEP_APP_BASE_VA:#010x} id={app_id} rev={app_rev} main=+{entry_off:#x} close=+{exit_off:#x} body={}B fnv64={actual_fnv:#018x}",
                    path.display(),
                    body.len()
                );
            }
        }
    } else if magic == MAGIC_ADM8 {
        let mod_id = read_u16_le(&data, 6);
        let vid = read_u16_le(&data, 8);
        let did = read_u16_le(&data, 10);
        if body.len() >= ADM_PQC_ENVELOPE_SIZE && &body[0..4] == &ADM_PQC_MAGIC {
            let env = &body[..ADM_PQC_ENVELOPE_SIZE];
            let drv_body = &body[ADM_PQC_ENVELOPE_SIZE..];
            let pqc_ver = read_u16_le(env, 4);
            let sec_flags = read_u16_le(env, 6);
            let cipher = read_u16_le(env, 8);
            let pt_len = read_u32_le(env, 12) as usize;
            if pqc_ver != ADM_PQC_VERSION || cipher != ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA {
                die(&format!("Invalid ADMS version/cipher (ver={pqc_ver}, cipher={cipher})"));
            }
            if pt_len == 0 || pt_len != drv_body.len() {
                die(&format!("ADMS payload length mismatch (pt_len={pt_len}, actual={})", drv_body.len()));
            }
            if (entry_off as usize) >= pt_len || (exit_off as usize) >= pt_len {
                die("module_init/module_unload offset out of payload bounds");
            }
            if data.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
                die("Container signature leak detected in ADMS binary");
            }

            let mut kem_ct = [0u8; MLKEM_CT_BYTES];
            kem_ct.copy_from_slice(&env[32..32 + MLKEM_CT_BYTES]);
            let ss = mlkem512_decapsulate_for_system(&kem_ct);

            let mut hdr_zero = [0u8; 32];
            hdr_zero.copy_from_slice(&data[0..32]);
            hdr_zero[24..32].copy_from_slice(&[0u8; 8]);
            let mut key_mat = [0u8; 76];
            shake256_xof(&[b"ABANTO-ADM8-V2-AEAD", &ss, &hdr_zero], &mut key_mat);
            let mut aead_key = [0u8; 32];
            let mut nonce = [0u8; 12];
            aead_key.copy_from_slice(&key_mat[0..32]);
            nonce.copy_from_slice(&key_mat[32..44]);
            if !ct_eq(&nonce, &env[800..812]) {
                die("ADMS nonce verification failed (ML-KEM-512 decapsulation mismatch)");
            }

            let otk_block = chacha20_block(&aead_key, 0, &nonce);
            let mut otk = [0u8; 32];
            otk.copy_from_slice(&otk_block[..32]);
            let mut aad = Vec::with_capacity(32 + ADM_ENV_POLY_PREFIX_LEN);
            aad.extend_from_slice(&hdr_zero);
            aad.extend_from_slice(&env[..ADM_ENV_POLY_PREFIX_LEN]);
            let poly_tag = poly1305_mac(&otk, &aad, drv_body);
            if !ct_eq(&poly_tag, &env[812..828]) {
                die("ADMS Poly1305 AEAD tag verification failed");
            }

            let auth_tag = sha3_256_parts(&[
                b"SLHDSA8-ADM8-V2-TAG!",
                &ss,
                &hdr_zero,
                &env[..ADM_ENV_AUTH_PREFIX_LEN],
                drv_body,
            ]);
            if !ct_eq(&auth_tag, &env[832..864]) {
                die("ADMS SLH-DSA/SHA3-256 auth tag verification failed");
            }

            let bss_len = read_u32_le(env, 828);
            if pt_len.checked_add(bss_len as usize).is_none() {
                die("ADMS pt_len + bss_len overflows usize");
            }
            let text_pages = read_u16_le(env, 10) as u32;
            let rodata_pages = read_u16_le(env, 30) as u32;
            let total_pages = ((pt_len.saturating_add(4095)) / 4096) as u32;
            let bss_pages = (bss_len.saturating_add(4095)) / 4096;
            let (_, _, arch_status) = parse_optional_abwx(&data, body_end, total_pages.saturating_add(bss_pages), "ADM8");
            let wx_status = if text_pages > 0 {
                if text_pages.saturating_add(rodata_pages) > total_pages {
                    die(&format!(
                        "W^X segment metadata overflow in ADMS (text={text_pages}p + rodata={rodata_pages}p > total={total_pages}p)"
                    ));
                }
                format!("OK(text={text_pages}p,rodata={rodata_pages}p,data={}p)", total_pages.saturating_sub(text_pages + rodata_pages))
            } else {
                "WARN(unsplit)".to_string()
            };
            let sealed = (sec_flags & ADM_SEC_FLAG_SEALED) != 0;
            println!(
                "[abanto-forge] OK ADM8 v2 (ADMS {}): {} | base={ADM_MODULE_BASE_VA:#010x} id={mod_id} arch={arch_status} vid:did={vid:04x}:{did:04x} init=+{entry_off:#x} unload=+{exit_off:#x} drv={pt_len}B bss={bss_len}B total={}B fnv64={actual_fnv:#018x} | W^X={wx_status} ABI=v8.3(sys=33/34/37/38,AudioRing={AUDIO_RING_VA:#x}/{AUDIO_RING_MAX_BYTES}B) ML-KEM-512=OK Poly1305=OK SLH-DSA/SHA3-256=OK",
                if sealed { "signed+sealed" } else { "signed" },
                path.display(),
                data.len()
            );
        } else {
            if (entry_off as usize) >= body.len() || (exit_off as usize) >= body.len() {
                die("Legacy ADM8 init/unload offset out of bounds");
            }
            if body.len() >= 4 && &body[0..4] == &MAGIC_AUIR {
                let (mk, caps, insns, dsz, mem) = validate_uir_payload(body, "ADM8-AUIR");
                let total_pages = ((body.len().saturating_add(4095)) / 4096) as u32;
                let (wx_status, abi_status, arch_status) = parse_optional_abwx(&data, body_end, total_pages, "ADM8");
                println!(
                    "[abanto-forge] OK ADM8 universal (AUIR): {} | base={ADM_MODULE_BASE_VA:#010x} id={mod_id} arch={arch_status} vid:did={vid:04x}:{did:04x} kind={mk} caps={caps:#x} insns={insns} data={dsz}B mem={mem}B body={}B total={}B fnv64={actual_fnv:#018x} | W^X={wx_status} ABI={abi_status}",
                    path.display(),
                    body.len(),
                    data.len()
                );
            } else {
                println!(
                    "[abanto-forge] OK ADM8 v1 (legacy unsigned flat): {} | base={ADM_MODULE_BASE_VA:#010x} id={mod_id} vid:did={vid:04x}:{did:04x} init=+{entry_off:#x} unload=+{exit_off:#x} body={}B fnv64={actual_fnv:#018x}",
                    path.display(),
                    body.len()
                );
            }
        }
    } else {
        die(&format!(
            "Unrecognized magic {:02x}{:02x}{:02x}{:02x} (expected AEP8, ADM8, AOS8, or AUI8)",
            magic[0], magic[1], magic[2], magic[3]
        ));
    }
}

// ============================================================================
// ABANTO-AFS24 GPT Partition 2 Injector (`--install-img <abanto.img>`)
// ============================================================================

fn seal_sector_aead(key: &[u8; 32], rel_lba: u64, payload_496: &[u8; 496]) -> [u8; 512] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&rel_lba.to_le_bytes());
    let otk_block = chacha20_block(key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    let mut sector = [0u8; 512];
    sector[..496].copy_from_slice(payload_496);
    let mut off = 0usize;
    let mut ctr = 1u32;
    while off < 496 {
        let stream = chacha20_block(key, ctr, &nonce);
        let take = (496 - off).min(64);
        for j in 0..take {
            sector[off + j] ^= stream[j];
        }
        off += take;
        ctr += 1;
    }
    let tag = poly1305_mac(&otk, &rel_lba.to_le_bytes(), &sector[..496]);
    sector[496..512].copy_from_slice(&tag);
    sector
}

struct RawInode {
    kind: u8,
    path: [u8; 64],
    start_lba: u64,
    size_bytes: u32,
    sha3: [u8; 32],
}

fn inject_into_afs24_image(img_path: &Path, vfs_path: &str, data: &[u8]) {
    if vfs_path.len() > 64 {
        die("VFS path exceeds 64-byte RawInode limit");
    }
    let mut disk = fs::read(img_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", img_path.display())));
    let part_start = AFS24_PART_START_LBA;
    let part_start_bytes = part_start * SECTOR_SIZE;
    if disk.len() < part_start_bytes + (AFS_V24_DATA_START_LBA as usize + 64) * SECTOR_SIZE {
        die("Disk image too small to contain ABANTO-AFS24 GPT Partition 2");
    }
    let part_sectors = (disk.len() / SECTOR_SIZE).saturating_sub(part_start + 33);

    let read_rel = |buf: &[u8], rel_lba: u64| -> [u8; 512] {
        let off = (part_start + rel_lba as usize) * SECTOR_SIZE;
        let mut s = [0u8; 512];
        s.copy_from_slice(&buf[off..off + 512]);
        s
    };
    let write_rel = |buf: &mut [u8], rel_lba: u64, sec: &[u8; 512]| {
        let off = (part_start + rel_lba as usize) * SECTOR_SIZE;
        buf[off..off + 512].copy_from_slice(sec);
    };

    // Select highest valid ping-pong VfsRootHeader slot (32768 or 32769)
    let mut best_root: Option<[u8; 512]> = None;
    let mut best_epoch = 0u64;
    for slot in 0..2u64 {
        let sec = read_rel(&disk, AFS_V24_DATA_START_LBA + slot);
        let magic = read_u32_le(&sec, 0);
        let stored_crc = read_u32_le(&sec, 508);
        if magic == VFS_ROOT_MAGIC && crc32(&sec[0..508]) == stored_crc {
            let epoch = read_u64_le(&sec, 4);
            if best_root.is_none() || epoch > best_epoch {
                best_epoch = epoch;
                best_root = Some(sec);
            }
        }
    }
    let cur_root = best_root.unwrap_or_else(|| die("No valid VfsRootHeader (VFS$) found in ABANTO-AFS24 partition"));
    let vfs_dir_lba = read_u64_le(&cur_root, 12);
    let vfs_snap_lba = read_u64_le(&cur_root, 20);
    let mut cursor = read_u64_le(&cur_root, 28);
    let snap_count = read_u32_le(&cur_root, 40);

    // Read existing VfsDirPage and all leaf inodes
    let dir_sec = read_rel(&disk, vfs_dir_lba);
    if read_u32_le(&dir_sec, 0) != VFS_DIR_PAGE_MAGIC || crc32(&dir_sec[0..508]) != read_u32_le(&dir_sec, 508) {
        die("Corrupt VfsDirPage (VDP1) in ABANTO-AFS24 partition");
    }
    let leaf_count = read_u32_le(&dir_sec, 4) as usize;
    let mut inodes: Vec<RawInode> = Vec::new();
    for i in 0..leaf_count.min(60) {
        let ll = read_u64_le(&dir_sec, 16 + i * 8);
        let leaf = read_rel(&disk, ll);
        for slot in 0..4 {
            let off = slot * 128;
            let kind = leaf[off];
            if kind == 0 {
                continue;
            }
            let mut path = [0u8; 64];
            path.copy_from_slice(&leaf[off + 1..off + 65]);
            let start_lba = read_u64_le(&leaf, off + 65);
            let size_bytes = read_u32_le(&leaf, off + 73);
            let mut sha3 = [0u8; 32];
            sha3.copy_from_slice(&leaf[off + 77..off + 109]);
            inodes.push(RawInode {
                kind,
                path,
                start_lba,
                size_bytes,
                sha3,
            });
        }
    }

    // Write AEAD-sealed file sectors at cursor
    let sectors_needed = ((data.len() + 495) / 496).max(1) as u64;
    let file_start_lba = cursor;
    cursor += sectors_needed;
    if cursor + 16 >= part_sectors as u64 {
        die("ABANTO-AFS24 partition full");
    }
    for s in 0..sectors_needed as usize {
        let mut raw = [0u8; 496];
        let begin = s * 496;
        if begin < data.len() {
            let take = (data.len() - begin).min(496);
            raw[..take].copy_from_slice(&data[begin..begin + take]);
        }
        let sealed = seal_sector_aead(&QSE_KEY, file_start_lba + s as u64, &raw);
        write_rel(&mut disk, file_start_lba + s as u64, &sealed);
    }

    let mut path_buf = [0u8; 64];
    path_buf[..vfs_path.len()].copy_from_slice(vfs_path.as_bytes());
    let new_node = RawInode {
        kind: 1,
        path: path_buf,
        start_lba: file_start_lba,
        size_bytes: data.len() as u32,
        sha3: sha3_256(data),
    };
    if let Some(existing) = inodes.iter_mut().find(|n| n.path == path_buf) {
        *existing = new_node;
    } else {
        inodes.push(new_node);
    }

    // Rewrite leaf pages & recompute streaming SHA3-256 Merkle root
    let mut leaf_lbas: Vec<u64> = Vec::new();
    let mut merkle_acc = [0u8; 32];
    for chunk in inodes.chunks(4) {
        let mut leaf = [0u8; 512];
        for (slot, node) in chunk.iter().enumerate() {
            let off = slot * 128;
            leaf[off] = node.kind;
            leaf[off + 1..off + 65].copy_from_slice(&node.path);
            leaf[off + 65..off + 73].copy_from_slice(&node.start_lba.to_le_bytes());
            leaf[off + 73..off + 77].copy_from_slice(&node.size_bytes.to_le_bytes());
            leaf[off + 77..off + 109].copy_from_slice(&node.sha3);

            let mut h_in = [0u8; 128];
            h_in[0..32].copy_from_slice(&merkle_acc);
            h_in[32..96].copy_from_slice(&node.path);
            h_in[96..128].copy_from_slice(&node.sha3);
            merkle_acc = sha3_256(&h_in);
        }
        let lba = cursor;
        cursor += 1;
        write_rel(&mut disk, lba, &leaf);
        leaf_lbas.push(lba);
    }
    if leaf_lbas.len() > 60 {
        die("Too many VFS leaf pages for single DirPage");
    }

    // New VfsDirPage
    let mut new_dir = [0u8; 512];
    new_dir[0..4].copy_from_slice(&VFS_DIR_PAGE_MAGIC.to_le_bytes());
    new_dir[4..8].copy_from_slice(&(leaf_lbas.len() as u32).to_le_bytes());
    for (i, &ll) in leaf_lbas.iter().enumerate() {
        new_dir[16 + i * 8..24 + i * 8].copy_from_slice(&ll.to_le_bytes());
    }
    let dir_crc = crc32(&new_dir[0..508]);
    new_dir[508..512].copy_from_slice(&dir_crc.to_le_bytes());
    let new_dir_lba = cursor;
    cursor += 1;
    write_rel(&mut disk, new_dir_lba, &new_dir);

    // Ping-pong VfsRootHeader update (epoch + 1)
    let next_epoch = best_epoch + 1;
    let next_slot = AFS_V24_DATA_START_LBA + (next_epoch & 1);
    let mut new_root = [0u8; 512];
    new_root[0..4].copy_from_slice(&VFS_ROOT_MAGIC.to_le_bytes());
    new_root[4..12].copy_from_slice(&next_epoch.to_le_bytes());
    new_root[12..20].copy_from_slice(&new_dir_lba.to_le_bytes());
    new_root[20..28].copy_from_slice(&vfs_snap_lba.to_le_bytes());
    new_root[28..36].copy_from_slice(&cursor.to_le_bytes());
    new_root[36..40].copy_from_slice(&(inodes.len() as u32).to_le_bytes());
    new_root[40..44].copy_from_slice(&snap_count.to_le_bytes());
    new_root[44..76].copy_from_slice(&merkle_acc);
    let root_crc = crc32(&new_root[0..508]);
    new_root[508..512].copy_from_slice(&root_crc.to_le_bytes());
    write_rel(&mut disk, next_slot, &new_root);

    // Update triple-mirrored SuperBlocks free sector count
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        let mut sb = read_rel(&disk, lba);
        if read_u32_le(&sb, 0) == AFS_V24_MAGIC_SUPERBLOCK {
            sb[16..24].copy_from_slice(&((part_sectors as u64).saturating_sub(cursor)).to_le_bytes());
            sb[112..116].copy_from_slice(&0u32.to_le_bytes());
            let c = crc32(&sb);
            sb[112..116].copy_from_slice(&c.to_le_bytes());
            write_rel(&mut disk, lba, &sb);
        }
    }

    // Update triple-mirrored UltimaDescriptors with updated Merkle root
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        let mut desc = read_rel(&disk, lba);
        if read_u32_le(&desc, 0) == AFS_V24_MAGIC_ULTIMA
            && read_u32_le(&desc, 6) == AFS_V24_ETERNITY_HORIZON
        {
            desc[20..52].copy_from_slice(&merkle_acc);
            let c = crc32(&desc[0..508]);
            desc[508..512].copy_from_slice(&c.to_le_bytes());
            write_rel(&mut disk, lba, &desc);
        }
    }

    fs::write(img_path, &disk).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", img_path.display())));
    println!(
        "[abanto-forge] ABANTO-AFS24 updated: {vfs_path} ({}B, epoch={next_epoch}, inodes={}, slot_lba={next_slot})",
        data.len(),
        inodes.len()
    );
}
