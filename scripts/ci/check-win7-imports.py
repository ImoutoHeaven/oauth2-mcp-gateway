#!/usr/bin/env python3
"""Verify a PE32+ executable targets Windows 7 (6.1) and imports only 6.1.7600 exports."""

import argparse
from pathlib import Path
import struct
import sys

IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13
IMAGE_ORDINAL_FLAG64 = 1 << 63


def parse_allowlist(path):
    """Parse YY-Thunks Config/x64/6.1.7600.txt into {dll_lower: (names, ordinals)}."""
    allow = {}
    current = None
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip().lower()
            allow.setdefault(current, (set(), set()))
            continue
        if current is None or "=" not in line:
            continue
        ordinal_text, symbol = line.split("=", 1)
        ordinal_text = ordinal_text.strip()
        symbol = symbol.strip()
        names, ordinals = allow[current]
        try:
            ordinals.add(int(ordinal_text, 0))
        except ValueError:
            pass
        if symbol:
            names.add(symbol)
    return allow


def read_cstr(data, offset):
    if offset < 0 or offset >= len(data):
        raise ValueError(f"out-of-bounds string offset {offset:#x}")
    end = data.find(b"\x00", offset)
    if end == -1:
        raise ValueError(f"unterminated string at {offset:#x}")
    return data[offset:end].decode("ascii", errors="replace")


def make_rva_to_offset(sections):
    def rva_to_offset(rva):
        for va, vsize, raw_size, ptr in sections:
            span = max(vsize, raw_size)
            if va <= rva < va + span:
                rel = rva - va
                if rel < raw_size:
                    return ptr + rel
                return None
        return None
    return rva_to_offset


def read_thunks(data, rva_to_offset, thunk_rva):
    """Yield ('name', str) or ('ordinal', int) for an IMAGE_THUNK_DATA64 array."""
    offset = rva_to_offset(thunk_rva)
    if offset is None:
        raise ValueError(f"unmapped thunk table RVA {thunk_rva:#x}")
    items = []
    while True:
        (val,) = struct.unpack_from("<Q", data, offset)
        offset += 8
        if val == 0:
            break
        if val & IMAGE_ORDINAL_FLAG64:
            items.append(("ordinal", val & 0xFFFF))
        else:
            hint_name_off = rva_to_offset(val & 0x7FFFFFFFFFFFFFFF)
            if hint_name_off is None:
                raise ValueError(f"unmapped import hint/name RVA {val:#x}")
            items.append(("name", read_cstr(data, hint_name_off + 2)))
    return items


def parse_pe64(path):
    data = Path(path).read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a DOS/PE file")
    (lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if data[lfanew:lfanew + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")

    coff_off = lfanew + 4
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
    if machine != 0x8664:
        raise ValueError(f"expected AMD64 machine (0x8664), got {machine:#x}")
    opt_off = coff_off + 20
    if opt_size < 112 or len(data) < opt_off + opt_size:
        raise ValueError("truncated PE optional header")

    (magic,) = struct.unpack_from("<H", data, opt_off)
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise ValueError(f"expected PE32+ (0x20b), got {magic:#x}")

    (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
    os_major, os_minor = struct.unpack_from("<HH", data, opt_off + 40)
    sub_major, sub_minor = struct.unpack_from("<HH", data, opt_off + 48)
    (num_dirs,) = struct.unpack_from("<I", data, opt_off + 108)
    dirs_off = opt_off + 112
    dirs = [
        struct.unpack_from("<II", data, dirs_off + i * 8)
        for i in range(min(num_dirs, (opt_size - 112) // 8))
    ]

    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, va, raw_size, ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, vsize, raw_size, ptr))
    rva_to_offset = make_rva_to_offset(sections)

    imports = []
    if len(dirs) > IMAGE_DIRECTORY_ENTRY_IMPORT and dirs[IMAGE_DIRECTORY_ENTRY_IMPORT][0]:
        imp_off = rva_to_offset(dirs[IMAGE_DIRECTORY_ENTRY_IMPORT][0])
        if imp_off is None:
            raise ValueError("unmapped import directory")
        while True:
            oft, _, _, name_rva, ft = struct.unpack_from("<5I", data, imp_off)
            imp_off += 20
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll_off = rva_to_offset(name_rva)
            if dll_off is None:
                raise ValueError(f"unmapped import DLL name RVA {name_rva:#x}")
            dll = read_cstr(data, dll_off)
            thunk_rva = oft if oft != 0 else ft
            for kind, val in read_thunks(data, rva_to_offset, thunk_rva):
                imports.append((dll, kind, val))

    if len(dirs) > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT and dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT][0]:
        del_off = rva_to_offset(dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT][0])
        if del_off is None:
            raise ValueError("unmapped delay-import directory")
        while True:
            gr_attrs, dll_name_ptr, _, _, int_ptr, _, _, _ = struct.unpack_from("<8I", data, del_off)
            del_off += 32
            if dll_name_ptr == 0:
                break
            if gr_attrs & 1:
                dll_rva = dll_name_ptr
                int_rva = int_ptr
            else:
                dll_rva = dll_name_ptr - image_base
                int_rva = int_ptr - image_base
            dll_off = rva_to_offset(dll_rva)
            if dll_off is None:
                raise ValueError(f"unmapped delay-import DLL name RVA {dll_rva:#x}")
            dll = read_cstr(data, dll_off)
            if int_rva:
                for kind, val in read_thunks(data, rva_to_offset, int_rva):
                    imports.append((dll, kind, val))

    return (os_major, os_minor), (sub_major, sub_minor), imports


def check(pe_path, allowlist_path):
    os_ver, sub_ver, imports = parse_pe64(pe_path)
    allow = parse_allowlist(allowlist_path)
    errors = []

    if os_ver[0] != 6 or os_ver[1] > 1:
        errors.append(
            f"OperatingSystemVersion {os_ver[0]}.{os_ver[1]} must be 6.0 or 6.1 (Windows 7)"
        )
    if sub_ver[0] != 6 or sub_ver[1] > 1:
        errors.append(
            f"SubsystemVersion {sub_ver[0]}.{sub_ver[1]} must be 6.0 or 6.1 (Windows 7)"
        )

    missing = []
    dlls = set()
    for dll, kind, val in imports:
        dll_key = dll.lower()
        dlls.add(dll_key)
        entry = allow.get(dll_key)
        if entry is None:
            missing.append((dll, f"#{val}" if kind == "ordinal" else val))
            continue
        names, ordinals = entry
        ok = (val in ordinals) if kind == "ordinal" else (val in names)
        if not ok:
            missing.append((dll, f"#{val}" if kind == "ordinal" else val))

    print(
        f"PE32+ {pe_path}: OS={os_ver[0]}.{os_ver[1]}, Subsystem={sub_ver[0]}.{sub_ver[1]}, "
        f"{len(dlls)} DLLs, {len(imports)} imports"
    )
    if errors or missing:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        for dll, sym in missing:
            print(f"MISSING: ({dll}, {sym})", file=sys.stderr)
        return 1
    print("PASS: all headers and imports are compatible with Windows 7 (6.1.7600)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pe_exe", help="Path to PE32+ executable")
    parser.add_argument("allowlist", help="Path to YY-Thunks 6.1.7600.txt")
    args = parser.parse_args()
    sys.exit(check(args.pe_exe, args.allowlist))


if __name__ == "__main__":
    main()
