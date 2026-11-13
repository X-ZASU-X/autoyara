"""Testlar va namoyish uchun XAVFSIZ soxta "zararli" namuna yasash.

Fayl to'g'ri PE32 tuzilmasiga ega, lekin uning kodi hech narsa qilmaydi
(funksiya prologi + `ret`). Ichida faqat zararli dasturlarga XOS SATRLAR bor
(C2 URL, mutex, ransom matni va h.k.) — YARA qoidasi yaratishni sinash uchun.

Ishlatish:
    python tests/fixtures/make_sample.py            # tests/fixtures/fake_malware.exe yaratadi
    python tests/fixtures/make_sample.py out.exe
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ASCII_STRINGS = [
    "http://update-check.evil-test.xyz/gate.php?id=%s&os=%s",
    "Global\\AutoYaraTestMutex_7f3a91",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "cmd.exe /c vssadmin delete shadows /all /quiet",
    "C:\\Users\\dev\\source\\repos\\TestBot\\Release\\TestBot.pdb",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TestBot/1.0",
    "185.141.27.99:4444",
    "[TestBot] payload stage 2 loaded",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "GetProcAddress",
    "kernel32.dll",
]
WIDE_STRINGS = [
    "Your files have been encrypted by the AutoYARA test sample",
    "%APPDATA%\\testbot\\config.dat",
    "TestBot keylogger started",
]
# Funksiya prologi + epilogi + ret (hech narsa qilmaydi)
CODE = bytes.fromhex("558BEC83EC10535657 33C0 8B4D08 8945FC 5F5E5B 8BE5 5D C3".replace(" ", ""))


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_fake_pe(extra_ascii: list[str] | None = None) -> bytes:
    data_blob = b""
    for s in ASCII_STRINGS + (extra_ascii or []):
        data_blob += s.encode("ascii") + b"\x00" * 3
    for s in WIDE_STRINGS:
        data_blob += s.encode("utf-16le") + b"\x00" * 4
    file_align, sect_align = 0x200, 0x1000
    text_raw = CODE.ljust(file_align, b"\xcc")
    data_raw = data_blob.ljust(_align(len(data_blob), file_align), b"\x00")

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    dos[0x40:0x40 + len(stub)] = stub

    file_header = struct.pack("<HHIIIHH", 0x14C, 2, 0x65000000, 0, 0, 0xE0, 0x0102)
    size_of_image = sect_align * 3
    opt = struct.pack(
        "<HBB9I6H4I2H6I",
        0x10B, 14, 0, len(text_raw), len(data_raw), 0,
        0x1000, 0x1000, 0x2000, 0x400000, sect_align, file_align,
        6, 0, 0, 0, 6, 0,
        0, size_of_image, 0x200, 0,
        3, 0x8140,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"\x00" * (16 * 8)

    def section(name: bytes, vsize: int, va: int, raw_size: int, raw_ptr: int, ch: int) -> bytes:
        return struct.pack("<8s6I2HI", name, vsize, va, raw_size, raw_ptr, 0, 0, 0, 0, ch)

    sections = section(b".text", len(CODE), 0x1000, len(text_raw), 0x200, 0x60000020)
    sections += section(b".data", len(data_blob), 0x2000, len(data_raw), 0x200 + len(text_raw), 0xC0000040)

    headers = bytes(dos) + b"PE\x00\x00" + file_header + opt + sections
    headers = headers.ljust(0x200, b"\x00")
    return headers + text_raw + data_raw


def build_clean_pe() -> bytes:
    """Toza (goodware) ko'rinishidagi PE — faqat umumiy satrlar."""
    global ASCII_STRINGS, WIDE_STRINGS
    saved = ASCII_STRINGS, WIDE_STRINGS
    try:
        ASCII_STRINGS = ["GetProcAddress", "kernel32.dll", "Hello from a clean program", "Settings saved."]
        WIDE_STRINGS = ["Clean Application v1.0"]
        return build_fake_pe()
    finally:
        ASCII_STRINGS, WIDE_STRINGS = saved


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("fake_malware.exe")
    out.write_bytes(build_fake_pe())
    print(f"Yaratildi: {out} ({out.stat().st_size} bayt)")
