#!/usr/bin/env python3
"""abanto_js_pack.py — Bundle a JavaScript desktop app with `ajs.aep` into an installable `.aep`.

Appends an `AJSP` v1 payload trailer (`magic`, `version`, `app_name_len`, `script_len`,
`app_name`, `script_bytes`, `fnv1a_64`) to a valid AEP8 `ajs.aep` runtime binary and
updates the 32-byte AEP8 header's payload length and FNV-1a-64 checksum.
"""

import argparse
import os
import struct
import sys

MAGIC_AEP8 = b"AEP8"
MAGIC_AJSP = b"AJSP"
AEP_HEADER_SIZE = 32
AJSP_VERSION = 1


def fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def pack_js_aep(runtime_bytes: bytes, app_name: str, script_bytes: bytes, app_id: int | None = None) -> bytes:
    if len(runtime_bytes) < AEP_HEADER_SIZE or runtime_bytes[:4] != MAGIC_AEP8:
        raise ValueError("Input runtime is not a valid AEP8 package (missing AEP8 header)")

    hdr = bytearray(runtime_bytes[:AEP_HEADER_SIZE])
    payload = bytearray(runtime_bytes[AEP_HEADER_SIZE:])

    name_bytes = app_name.encode("utf-8")[:64]
    trailer_body = (
        MAGIC_AJSP
        + struct.pack("<HHH", AJSP_VERSION, len(name_bytes), len(script_bytes))
        + name_bytes
        + script_bytes
    )
    trailer_crc = fnv1a_64(trailer_body)
    trailer = trailer_body + struct.pack("<Q", trailer_crc)

    payload.extend(trailer)
    new_checksum = fnv1a_64(payload)

    if app_id is not None:
        hdr[6:8] = struct.pack("<H", app_id & 0xFFFF)
    hdr[20:24] = struct.pack("<I", len(payload))
    hdr[24:32] = struct.pack("<Q", new_checksum)
    return bytes(hdr) + bytes(payload)


def main() -> int:
    parser = argparse.ArgumentParser(description="Bundle a .js app with ajs.aep into an installable .aep")
    parser.add_argument("--runtime", required=True, help="Path to base ajs.aep runtime binary")
    parser.add_argument("--script", required=True, help="Path to developer .js desktop app script")
    parser.add_argument("--name", required=True, help="Application name (UTF-8, max 64 bytes)")
    parser.add_argument("--out", required=True, help="Output .aep package path")
    parser.add_argument("--app-id", type=int, default=None, help="Optional AEP8 app_id override")
    args = parser.parse_args()

    if not os.path.isfile(args.runtime):
        print(f"[abanto_js_pack] Runtime not found: {args.runtime}", file=sys.stderr)
        return 1
    if not os.path.isfile(args.script):
        print(f"[abanto_js_pack] Script not found: {args.script}", file=sys.stderr)
        return 1

    with open(args.runtime, "rb") as rf:
        runtime_bytes = rf.read()
    with open(args.script, "rb") as sf:
        script_bytes = sf.read()
    if len(script_bytes) > 65535:
        print("[abanto_js_pack] Script exceeds 65535 byte AJSP trailer limit", file=sys.stderr)
        return 1

    try:
        out_bytes = pack_js_aep(runtime_bytes, args.name, script_bytes, args.app_id)
    except ValueError as exc:
        print(f"[abanto_js_pack] {exc}", file=sys.stderr)
        return 1

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "wb") as wf:
        wf.write(out_bytes)

    print(
        f"[abanto_js_pack] Packed '{args.name}' ({len(script_bytes)}B JS) + {args.runtime} "
        f"-> {args.out} ({len(out_bytes)}B total)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
