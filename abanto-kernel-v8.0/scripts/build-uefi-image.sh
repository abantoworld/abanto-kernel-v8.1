#!/usr/bin/env bash
set -euo pipefail

# ABANTO-KERNEL v8.0 — Real Hardware Dual-Arch (x86_64 + AArch64) UEFI Image Builder
# Output Binaries:
#   - abanto-kernel.akb  (Pure Hybrid Kernel: Tier 0, 1, 2, 4; FATK when --arch all)
#   - abanto-os.aos      (Independent OS Module: Tier 3 & Tier 5; FATM when --arch all)
#   - asutra-gui.aui     (Independent GPU-Native GUI Module: Tier 6; FATM when --arch all)
#   - BOOTX64.EFI / BOOTAA64.EFI (UEFI loaders)
#
# Supports incremental flags:
#   --arch <x86_64|aarch64|all>  Target architecture (default: x86_64)
#   --only-kernel                Recompile & update only abanto-kernel.akb
#   --only-os                    Recompile & update only abanto-os.aos
#   --only-gui                   Recompile & update only asutra-gui.aui

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
ESP_DIR="${DIST_DIR}/esp"
LIMINE_DIR="${DIST_DIR}/limine"
IMG_PATH="${DIST_DIR}/abanto-v8-uefi.img"
ISO_PATH="${DIST_DIR}/abanto-v8-uefi.iso"
TARGET="x86_64-unknown-none"
TARGET_ARM64="aarch64-unknown-none"
ARCH="x86_64"

BUILD_KERNEL=0
BUILD_OS=0
BUILD_GUI=0
EXPECT_ARCH=0

for arg in "$@"; do
    if [ "$EXPECT_ARCH" -eq 1 ]; then
        ARCH="$arg"
        EXPECT_ARCH=0
        continue
    fi
    case "$arg" in
        --arch)        EXPECT_ARCH=1 ;;
        --arch=*)      ARCH="${arg#--arch=}" ;;
        --only-kernel) BUILD_KERNEL=1 ;;
        --only-os)     BUILD_OS=1 ;;
        --only-gui)    BUILD_GUI=1 ;;
        --help|-h)
            printf 'Usage: %s [--arch x86_64|aarch64|all] [--only-kernel] [--only-os] [--only-gui]\n' "$0"
            exit 0
            ;;
        *)
            printf '[abanto-build] Unknown option: %s\n' "$arg" >&2
            exit 1
            ;;
    esac
done

if [ "$EXPECT_ARCH" -eq 1 ]; then
    printf '[abanto-build] ERROR: --arch requires a value (x86_64|aarch64|all)\n' >&2
    exit 1
fi

case "$ARCH" in
    x86_64|aarch64|all) ;;
    *)
        printf '[abanto-build] ERROR: unsupported --arch %s (expected x86_64|aarch64|all)\n' "$ARCH" >&2
        exit 1
        ;;
esac

if [ $((BUILD_KERNEL + BUILD_OS + BUILD_GUI)) -eq 0 ]; then
    BUILD_KERNEL=1
    BUILD_OS=1
    BUILD_GUI=1
fi

log() {
    printf '[abanto-build] %s\n' "$*"
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf '[abanto-build] ERROR: missing required tool: %s\n' "$1" >&2
        exit 1
    fi
}

require_cmd cargo
require_cmd rustup
require_cmd dd
require_cmd parted
require_cmd mkfs.fat
require_cmd mmd
require_cmd mcopy

mkdir -p "${DIST_DIR}" "${ESP_DIR}/EFI/BOOT" "${ESP_DIR}/boot" "${ESP_DIR}/samples" "${ESP_DIR}/updates" "${ESP_DIR}/system/drivers" "${ESP_DIR}/apps"

build_os() {
    log "Building abanto-os -> abanto-os.aos (AOS8 custom binary)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-os \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abanto-os/user-os.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack "${ROOT_DIR}/target/${TARGET}/release/abanto-os" "${ESP_DIR}/boot/abanto-os.aos" os
}

build_gui() {
    log "Building asutra-gui -> asutra-gui.aui (AUI8 custom binary)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p asutra-gui \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/asutra-gui/user-gui.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack "${ROOT_DIR}/target/${TARGET}/release/asutra-gui" "${ESP_DIR}/boot/asutra-gui.aui" gui
}

build_kernel() {
    log "Building abanto-kernel -> abanto-kernel.akb (AKB8 custom binary)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-kernel \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abanto-kernel/kernel.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=kernel\", \"-C\", \"no-redzone=yes\", \"-C\", \"target-feature=-mmx,-sse,-sse2,+soft-float\"]"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack "${ROOT_DIR}/target/${TARGET}/release/abanto-kernel" "${ESP_DIR}/boot/abanto-kernel.akb" kernel
}

build_bridge_stub() {
    log "Building abanto-bridge-stub (x86_64) -> abanto-bridge-stub.bin..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-bridge \
        --bin abanto-bridge-stub \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abanto-bridge/bridge.ld\", \"-C\", \"relocation-model=static\"]"
    cp "${ROOT_DIR}/target/${TARGET}/release/abanto-bridge-stub" "${ESP_DIR}/boot/abanto-bridge-stub.bin"
}

build_uefi_loader() {
    log "Building abanto-uefi-boot -> BOOTX64.EFI (AKB8 UEFI loader)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-uefi-boot \
        --target x86_64-unknown-uefi \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem
    cp "${ROOT_DIR}/target/x86_64-unknown-uefi/release/abanto-uefi-boot.efi" "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI"
}

build_os_arm64() {
    log "Building abanto-os (aarch64) -> abanto-os-aarch64.aos (AOS8)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-os \
        --target "${TARGET_ARM64}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET_ARM64}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abanto-os/user-os-aarch64.ld\", \"-C\", \"relocation-model=static\"]"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack "${ROOT_DIR}/target/${TARGET_ARM64}/release/abanto-os" "${DIST_DIR}/abanto-os-aarch64.aos" os
}

build_gui_arm64() {
    log "Building asutra-gui (aarch64) -> asutra-gui-aarch64.aui (AUI8)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p asutra-gui \
        --target "${TARGET_ARM64}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET_ARM64}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/asutra-gui/user-gui-aarch64.ld\", \"-C\", \"relocation-model=static\"]"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack "${ROOT_DIR}/target/${TARGET_ARM64}/release/asutra-gui" "${DIST_DIR}/asutra-gui-aarch64.aui" gui
}

build_kernel_arm64() {
    log "Building abanto-kernel (aarch64) -> abanto-kernel-aarch64.akb (AKB8)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-kernel \
        --target "${TARGET_ARM64}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET_ARM64}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abanto-kernel/kernel-aarch64.ld\", \"-C\", \"relocation-model=static\"]"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack "${ROOT_DIR}/target/${TARGET_ARM64}/release/abanto-kernel" "${DIST_DIR}/abanto-kernel-aarch64.akb" kernel
}

build_bridge_stub_arm64() {
    log "Building abanto-bridge-stub (aarch64) -> abanto-bridge-stub-aarch64.bin..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-bridge \
        --bin abanto-bridge-stub \
        --target "${TARGET_ARM64}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET_ARM64}.rustflags=[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abanto-bridge/bridge-aarch64.ld\", \"-C\", \"relocation-model=static\"]"
    cp "${ROOT_DIR}/target/${TARGET_ARM64}/release/abanto-bridge-stub" "${DIST_DIR}/abanto-bridge-stub-aarch64.bin"
}

build_uefi_loader_arm64() {
    log "Building abanto-uefi-boot (aarch64) -> BOOTAA64.EFI (AKB8/FATK UEFI loader)..."
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abanto-uefi-boot \
        --target aarch64-unknown-uefi \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem
    cp "${ROOT_DIR}/target/aarch64-unknown-uefi/release/abanto-uefi-boot.efi" "${ESP_DIR}/EFI/BOOT/BOOTAA64.EFI"
}

pack_polyglot_fat_binaries() {
    log "Packing polyglot FATK/FATM universal binaries via abanto-forge..."
    if [ -f "${DIST_DIR}/abanto-kernel-x86_64.akb" ] && [ -f "${DIST_DIR}/abanto-kernel-aarch64.akb" ]; then
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- pack-fat-kernel \
            --x86-kernel "${DIST_DIR}/abanto-kernel-x86_64.akb" \
            --arm64-kernel "${DIST_DIR}/abanto-kernel-aarch64.akb" \
            --out "${ESP_DIR}/boot/abanto-kernel.akb"
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- verify "${ESP_DIR}/boot/abanto-kernel.akb"
    fi
    if [ -f "${DIST_DIR}/abanto-os-x86_64.aos" ] && [ -f "${DIST_DIR}/abanto-os-aarch64.aos" ]; then
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- pack-fat-module \
            --x86-mod "${DIST_DIR}/abanto-os-x86_64.aos" \
            --arm64-mod "${DIST_DIR}/abanto-os-aarch64.aos" \
            --out "${ESP_DIR}/boot/abanto-os.aos"
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- verify "${ESP_DIR}/boot/abanto-os.aos"
    fi
    if [ -f "${DIST_DIR}/asutra-gui-x86_64.aui" ] && [ -f "${DIST_DIR}/asutra-gui-aarch64.aui" ]; then
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- pack-fat-module \
            --x86-mod "${DIST_DIR}/asutra-gui-x86_64.aui" \
            --arm64-mod "${DIST_DIR}/asutra-gui-aarch64.aui" \
            --out "${ESP_DIR}/boot/asutra-gui.aui"
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- verify "${ESP_DIR}/boot/asutra-gui.aui"
    fi
    if [ -f "${DIST_DIR}/abanto-bridge-stub-x86_64.bin" ] && [ -f "${DIST_DIR}/abanto-bridge-stub-aarch64.bin" ]; then
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- pack-fat-module \
            --x86-mod "${DIST_DIR}/abanto-bridge-stub-x86_64.bin" \
            --arm64-mod "${DIST_DIR}/abanto-bridge-stub-aarch64.bin" \
            --out "${ESP_DIR}/boot/abanto-bridge-stub.bin"
        cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" -p abanto-forge -- verify "${ESP_DIR}/boot/abanto-bridge-stub.bin"
    fi
}

build_sample_adm() {
    log "Building sample-audio-driver -> audio.adm (v1) & audio_v2.adm (v2) [ADM8]..."
    local flags="[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/sample-audio-driver/driver-adm.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p sample-audio-driver \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-adm "${ROOT_DIR}/target/${TARGET}/release/sample-audio-driver" "${ESP_DIR}/samples/audio.adm" 101 0x8086 0x2668

    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p sample-audio-driver \
        --features v2 \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-adm "${ROOT_DIR}/target/${TARGET}/release/sample-audio-driver" "${ESP_DIR}/samples/audio_v2.adm" 101 0x8086 0x2668
}

build_sample_aep() {
    log "Building sample-videoplayer-app & sample-firefox-app -> videoplayer.aep & firefox.aep [AEP8]..."
    local vid_flags="[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/sample-videoplayer-app/app-aep.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p sample-videoplayer-app \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${vid_flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-aep "${ROOT_DIR}/target/${TARGET}/release/sample-videoplayer-app" "${ESP_DIR}/samples/videoplayer.aep" 201 1

    local ff_flags="[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/sample-firefox-app/app-aep.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p sample-firefox-app \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${ff_flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-aep "${ROOT_DIR}/target/${TARGET}/release/sample-firefox-app" "${ESP_DIR}/samples/firefox.aep" 202 1
}

build_abantofs_adm() {
    log "Building abantofs-v24 -> abantofs.adm (v24) & abantofs_v25.adm (v25) [ADM8]..."
    local flags="[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/abantofs-v24/driver-adm.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abantofs-v24 \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-adm "${ROOT_DIR}/target/${TARGET}/release/abantofs-v24" "${ESP_DIR}/samples/abantofs.adm" 200 0xFFFF 0xAF24

    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p abantofs-v24 \
        --features v2 \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-adm "${ROOT_DIR}/target/${TARGET}/release/abantofs-v24" "${ESP_DIR}/updates/abantofs_v25.adm" 200 0xFFFF 0xAF24
}

build_ata_ahci_adm() {
    log "Building driver-ata-ahci -> ata_ahci.adm [ADM8, id=210]..."
    local flags="[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/driver-ata-ahci/driver-adm.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p driver-ata-ahci \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-adm "${ROOT_DIR}/target/${TARGET}/release/driver-ata-ahci" "${ESP_DIR}/samples/ata_ahci.adm" 210 0x8086 0x7010
}

build_asutra_gpu_adm() {
    log "Building driver-asutra-gpu -> asutra_gpu.adm [ADM8, id=217]..."
    local flags="[\"-C\", \"link-arg=-T${ROOT_DIR}/crates/driver-asutra-gpu/driver-adm.ld\", \"-C\", \"relocation-model=static\", \"-C\", \"code-model=small\"]"
    cargo build \
        --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p driver-asutra-gpu \
        --target "${TARGET}" \
        --release \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --config "target.${TARGET}.rustflags=${flags}"
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        pack-adm "${ROOT_DIR}/target/${TARGET}/release/driver-asutra-gpu" "${ESP_DIR}/samples/asutra_gpu.adm" 217 0x1AF4 0x1050
}

if [ "$ARCH" = "x86_64" ] || [ "$ARCH" = "all" ]; then
    [ "$BUILD_OS" -eq 1 ] && build_os && cp "${ESP_DIR}/boot/abanto-os.aos" "${DIST_DIR}/abanto-os-x86_64.aos"
    [ "$BUILD_GUI" -eq 1 ] && build_gui && cp "${ESP_DIR}/boot/asutra-gui.aui" "${DIST_DIR}/asutra-gui-x86_64.aui"
    [ "$BUILD_KERNEL" -eq 1 ] && build_kernel && cp "${ESP_DIR}/boot/abanto-kernel.akb" "${DIST_DIR}/abanto-kernel-x86_64.akb"
    build_bridge_stub && cp "${ESP_DIR}/boot/abanto-bridge-stub.bin" "${DIST_DIR}/abanto-bridge-stub-x86_64.bin"
fi

if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "all" ]; then
    [ "$BUILD_OS" -eq 1 ] && build_os_arm64
    [ "$BUILD_GUI" -eq 1 ] && build_gui_arm64
    [ "$BUILD_KERNEL" -eq 1 ] && build_kernel_arm64
    build_bridge_stub_arm64
    build_uefi_loader_arm64
    if [ "$ARCH" = "aarch64" ]; then
        [ -f "${DIST_DIR}/abanto-os-aarch64.aos" ] && cp "${DIST_DIR}/abanto-os-aarch64.aos" "${ESP_DIR}/boot/abanto-os.aos"
        [ -f "${DIST_DIR}/asutra-gui-aarch64.aui" ] && cp "${DIST_DIR}/asutra-gui-aarch64.aui" "${ESP_DIR}/boot/asutra-gui.aui"
        [ -f "${DIST_DIR}/abanto-kernel-aarch64.akb" ] && cp "${DIST_DIR}/abanto-kernel-aarch64.akb" "${ESP_DIR}/boot/abanto-kernel.akb"
        [ -f "${DIST_DIR}/abanto-bridge-stub-aarch64.bin" ] && cp "${DIST_DIR}/abanto-bridge-stub-aarch64.bin" "${ESP_DIR}/boot/abanto-bridge-stub.bin"
    fi
fi

if [ "$ARCH" = "all" ]; then
    pack_polyglot_fat_binaries
fi

# Ensure all binaries exist in ESP staging if doing a partial build on a clean tree
[ -f "${ESP_DIR}/boot/abanto-os.aos" ] || build_os
[ -f "${ESP_DIR}/boot/asutra-gui.aui" ] || build_gui
[ -f "${ESP_DIR}/boot/abanto-kernel.akb" ] || build_kernel
[ -f "${ESP_DIR}/boot/abanto-bridge-stub.bin" ] || build_bridge_stub
if [ "$ARCH" = "x86_64" ] || [ "$ARCH" = "all" ]; then
    [ -f "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI" ] || build_uefi_loader
fi
[ -f "${ESP_DIR}/samples/audio.adm" ] || build_sample_adm
[ -f "${ESP_DIR}/samples/audio_v2.adm" ] || build_sample_adm
[ -f "${ESP_DIR}/samples/videoplayer.aep" ] || build_sample_aep
[ -f "${ESP_DIR}/samples/firefox.aep" ] || build_sample_aep
[ -f "${ESP_DIR}/samples/abantofs.adm" ] || build_abantofs_adm
[ -f "${ESP_DIR}/updates/abantofs_v25.adm" ] || build_abantofs_adm
[ -f "${ESP_DIR}/samples/ata_ahci.adm" ] || build_ata_ahci_adm
[ -f "${ESP_DIR}/samples/asutra_gpu.adm" ] || build_asutra_gpu_adm

cp "${ROOT_DIR}/limine.conf" "${ESP_DIR}/boot/limine.conf"
cp "${ROOT_DIR}/limine.conf" "${ESP_DIR}/limine.conf"

PART_IMG="${DIST_DIR}/esp_part.fat32"
if [ -f "${IMG_PATH}" ] && [ $((BUILD_KERNEL + BUILD_OS + BUILD_GUI)) -lt 3 ]; then
    log "Incrementally patching FAT32 ESP (Part1: LBA 2048..133119) inside existing ${IMG_PATH}..."
    dd if="${IMG_PATH}" of="${PART_IMG}" bs=512 skip=2048 count=131072 status=none
    [ "$BUILD_KERNEL" -eq 1 ] && mcopy -o -i "${PART_IMG}" "${ESP_DIR}/boot/abanto-kernel.akb" ::/boot/abanto-kernel.akb
    [ "$BUILD_OS" -eq 1 ]     && mcopy -o -i "${PART_IMG}" "${ESP_DIR}/boot/abanto-os.aos"     ::/boot/abanto-os.aos
    [ "$BUILD_GUI" -eq 1 ]    && mcopy -o -i "${PART_IMG}" "${ESP_DIR}/boot/asutra-gui.aui"    ::/boot/asutra-gui.aui
    mcopy -o -i "${PART_IMG}" "${ESP_DIR}/limine.conf" ::/limine.conf
    mcopy -o -i "${PART_IMG}" "${ESP_DIR}/boot/limine.conf" ::/boot/limine.conf
    dd if="${PART_IMG}" of="${IMG_PATH}" bs=512 seek=2048 conv=notrunc status=none
    rm -f "${PART_IMG}"
else
    log "Creating 192 MiB Dual-GPT image (Part1=ABANTO-ESP 64MiB, Part2=ABANTO-AFS24 ~127MiB)..."
    rm -f "${IMG_PATH}" "${PART_IMG}"
    dd if=/dev/zero of="${IMG_PATH}" bs=1M count=192 status=none
    parted -s "${IMG_PATH}" mklabel gpt
    parted -s "${IMG_PATH}" mkpart "ABANTO-ESP" fat32 2048s 133119s
    parted -s "${IMG_PATH}" set 1 esp on
    parted -s "${IMG_PATH}" mkpart "ABANTO-AFS24" 133120s 393182s

    dd if=/dev/zero of="${PART_IMG}" bs=512 count=131072 status=none
    mkfs.fat -F 32 -n "ABANTO_ESP" "${PART_IMG}" >/dev/null

    mmd -i "${PART_IMG}" ::/EFI ::/EFI/BOOT ::/boot ::/samples ::/updates ::/system ::/system/drivers ::/apps
    [ -f "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI" ] && mcopy -i "${PART_IMG}" "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
    [ -f "${ESP_DIR}/EFI/BOOT/BOOTAA64.EFI" ] && mcopy -i "${PART_IMG}" "${ESP_DIR}/EFI/BOOT/BOOTAA64.EFI" ::/EFI/BOOT/BOOTAA64.EFI
    mcopy -i "${PART_IMG}" "${ESP_DIR}/limine.conf" ::/limine.conf
    mcopy -i "${PART_IMG}" "${ESP_DIR}/boot/limine.conf" ::/boot/limine.conf
    mcopy -i "${PART_IMG}" "${ESP_DIR}/boot/abanto-kernel.akb" ::/boot/abanto-kernel.akb
    [ -f "${ESP_DIR}/boot/abanto-bridge-stub.bin" ] && mcopy -i "${PART_IMG}" "${ESP_DIR}/boot/abanto-bridge-stub.bin" ::/boot/abanto-bridge-stub.bin
    mcopy -i "${PART_IMG}" "${ESP_DIR}/boot/abanto-os.aos" ::/boot/abanto-os.aos
    mcopy -i "${PART_IMG}" "${ESP_DIR}/boot/asutra-gui.aui" ::/boot/asutra-gui.aui
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/audio.adm" ::/samples/audio.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/audio_v2.adm" ::/samples/audio_v2.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/videoplayer.aep" ::/samples/videoplayer.aep
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/firefox.aep" ::/samples/firefox.aep
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/abantofs.adm" ::/samples/abantofs.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/ata_ahci.adm" ::/samples/ata_ahci.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/ata_ahci.adm" ::/system/drivers/ata_ahci.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/asutra_gpu.adm" ::/samples/asutra_gpu.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/samples/asutra_gpu.adm" ::/system/drivers/asutra_gpu.adm
    mcopy -i "${PART_IMG}" "${ESP_DIR}/updates/abantofs_v25.adm" ::/updates/abantofs_v25.adm

    dd if="${PART_IMG}" of="${IMG_PATH}" bs=512 seek=2048 conv=notrunc status=none
    rm -f "${PART_IMG}"

    log "Formatting GPT Partition 2 (ABANTO-AFS24) with AbantoFS v24 via xtask..."
    cargo run --manifest-path "${ROOT_DIR}/xtask/Cargo.toml" -- \
        format-afs24 "${IMG_PATH}" 133120 260063 \
        "/samples/audio.adm=${ESP_DIR}/samples/audio.adm" \
        "/samples/audio_v2.adm=${ESP_DIR}/samples/audio_v2.adm" \
        "/samples/videoplayer.aep=${ESP_DIR}/samples/videoplayer.aep" \
        "/samples/firefox.aep=${ESP_DIR}/samples/firefox.aep" \
        "/samples/abantofs.adm=${ESP_DIR}/samples/abantofs.adm" \
        "/samples/ata_ahci.adm=${ESP_DIR}/samples/ata_ahci.adm" \
        "/samples/asutra_gpu.adm=${ESP_DIR}/samples/asutra_gpu.adm" \
        "/system/drivers/abantofs.adm=${ESP_DIR}/samples/abantofs.adm" \
        "/system/drivers/ata_ahci.adm=${ESP_DIR}/samples/ata_ahci.adm" \
        "/system/drivers/asutra_gpu.adm=${ESP_DIR}/samples/asutra_gpu.adm" \
        "/updates/abantofs_v25.adm=${ESP_DIR}/updates/abantofs_v25.adm"
fi

log "Build complete: abanto-kernel.akb (AKB8) | abanto-os.aos (AOS8) | asutra-gui.aui (AUI8) | abantofs.adm (ADM8) | ata_ahci.adm (ADM8) | asutra_gpu.adm (ADM8)"
log "USB Image : ${IMG_PATH}"
printf '\nFlash onto real USB pendrive (VERIFY /dev/sdX FIRST!):\n'
printf '  sudo dd if=%s of=/dev/sdX bs=4M status=progress oflag=sync\n' "${IMG_PATH}"
