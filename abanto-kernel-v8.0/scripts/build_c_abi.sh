#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="build/c_abi"
mkdir -p "${OUT_DIR}"

CLANG_FLAGS=(
  --target=x86_64-unknown-none-elf
  -fuse-ld=lld
  -ffreestanding
  -fno-stack-protector
  -fno-pie
  -nostdlib
  -Wl,-no-pie
  -Wl,--unresolved-symbols=ignore-all
  -O2
  -Icrates/abanto-sdk/include
)

echo "[c-abi] Building freestanding C SDK examples into ${OUT_DIR}/ with strict W^X ALIGN(0x1000) linker scripts..."
clang "${CLANG_FLAGS[@]}" \
  -Wl,-T,crates/sample-videoplayer-app/app-aep.ld \
  crates/abanto-sdk/examples/hello_c_app.c \
  -o "${OUT_DIR}/hello_c_app.elf"

clang "${CLANG_FLAGS[@]}" \
  -Wl,-T,crates/sample-audio-driver/driver-adm.ld \
  crates/abanto-sdk/examples/hello_c_drv.c \
  -o "${OUT_DIR}/hello_c_drv.elf"

ls -lh "${OUT_DIR}/hello_c_app.elf" "${OUT_DIR}/hello_c_drv.elf"
echo "[c-abi] OK: hello_c_app.elf and hello_c_drv.elf built successfully with W^X page alignment."
