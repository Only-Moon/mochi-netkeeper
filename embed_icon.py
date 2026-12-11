#!/usr/bin/env python3
"""Embed mochi.ico as Win32 resource (RT_ICON + RT_GROUP_ICON) into the exe.
Pure Python via Windows API (ctypes) — no rc.exe/windres required.
Usage: python embed_icon.py <input_exe> <icon_file> <output_exe>
"""
import sys
import struct
import ctypes
from ctypes import wintypes
from pathlib import Path

if len(sys.argv) != 4:
    sys.exit("Usage: embed_icon.py <input_exe> <icon_file> <output_exe>")

EXE_PATH = Path(sys.argv[1])
ICO_PATH = Path(sys.argv[2])
OUT_PATH = Path(sys.argv[3])

if not EXE_PATH.exists():
    sys.exit(f"not found: {EXE_PATH}")
if not ICO_PATH.exists():
    sys.exit(f"not found: {ICO_PATH}")

ico_data = ICO_PATH.read_bytes()

# Parse ICO header to extract individual images
# ICO format: 2-byte reserved(0), 2-byte type(1=icon), 2-byte count
# Then count entries of 16 bytes each, then image data
if len(ico_data) < 6 or ico_data[0:2] != b'\x00\x00' or ico_data[2:4] != b'\x01\x00':
    sys.exit("not a valid ICO file")

count = int.from_bytes(ico_data[4:6], 'little')
entries = []
offset = 6
for i in range(count):
    if offset + 16 > len(ico_data):
        sys.exit("truncated ICO directory")
    e = ico_data[offset:offset+16]
    width = e[0] if e[0] != 0 else 256
    height = e[1] if e[1] != 0 else 256
    colors = e[2]
    reserved = e[3]
    planes = int.from_bytes(e[4:6], 'little')
    bitcount = int.from_bytes(e[6:8], 'little')
    size = int.from_bytes(e[8:12], 'little')
    img_offset = int.from_bytes(e[12:16], 'little')
    entries.append((width, height, colors, reserved, planes, bitcount, size, img_offset))
    offset += 16

# Build RT_GROUP_ICON directory
group_icon_dir = bytearray()
group_icon_dir += b'\x00\x00'  # reserved
group_icon_dir += b'\x01\x00'  # type (1 = icon)
group_icon_dir += struct.pack('<H', count)  # count

icon_resources = []
for i, (width, height, colors, reserved, planes, bitcount, size, img_offset) in enumerate(entries):
    icon_id = i + 1
    img_data = ico_data[img_offset:img_offset+size]
    icon_resources.append((3, icon_id, img_data))  # RT_ICON = 3
    group_icon_dir += bytes([width if width < 256 else 0])
    group_icon_dir += bytes([height if height < 256 else 0])
    group_icon_dir += bytes([colors])
    group_icon_dir += bytes([reserved])
    group_icon_dir += struct.pack('<H', planes)
    group_icon_dir += struct.pack('<H', bitcount)
    group_icon_dir += struct.pack('<I', size)
    group_icon_dir += struct.pack('<H', icon_id)

icon_resources.append((14, 1, bytes(group_icon_dir)))  # RT_GROUP_ICON = 14

# Windows Resource API via ctypes
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

BeginUpdateResourceW = kernel32.BeginUpdateResourceW
BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
BeginUpdateResourceW.restype = wintypes.HANDLE

UpdateResourceW = kernel32.UpdateResourceW
UpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.WORD, wintypes.LPVOID, wintypes.DWORD]
UpdateResourceW.restype = wintypes.BOOL

EndUpdateResourceW = kernel32.EndUpdateResourceW
EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
EndUpdateResourceW.restype = wintypes.BOOL

MAKEINTRESOURCE = lambda i: wintypes.LPCWSTR(i)

import shutil
shutil.copy2(EXE_PATH, OUT_PATH)

h = BeginUpdateResourceW(str(OUT_PATH), False)
if not h:
    sys.exit(f"BeginUpdateResource failed: {ctypes.get_last_error()}")

for rtype, rid, data in icon_resources:
    rt = MAKEINTRESOURCE(rtype)
    rn = MAKEINTRESOURCE(rid)
    buf = ctypes.create_string_buffer(data)
    if not UpdateResourceW(h, rt, rn, 0x0409, buf, len(data)):
        err = ctypes.get_last_error()
        EndUpdateResourceW(h, True)
        sys.exit(f"UpdateResource failed for type={rtype} id={rid}: {err}")

if not EndUpdateResourceW(h, False):
    sys.exit(f"EndUpdateResource failed: {ctypes.get_last_error()}")

print(f"Icon embedded into {OUT_PATH}")
