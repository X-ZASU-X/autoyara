"""Fayl turini "magic" baytlar orqali aniqlash va mos YARA shartini qaytarish."""

from __future__ import annotations

import io
import math
import zipfile
from collections import Counter
from dataclasses import dataclass

# (prefiks, tur, YARA sharti)
_MAGIC: list[tuple[bytes, str, str | None]] = [
    (b"MZ", "pe", "uint16(0) == 0x5A4D"),
    (b"\x7fELF", "elf", "uint32(0) == 0x464C457F"),
    (b"%PDF", "pdf", "uint32(0) == 0x46445025"),
    (b"PK\x03\x04", "zip", "uint32(0) == 0x04034B50"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "uint32(0) == 0xE011CFD0"),
    (b"{\\rt", "rtf", "uint32(0) == 0x74725C7B"),
    (b"\xcf\xfa\xed\xfe", "macho", "uint32(0) == 0xFEEDFACF"),
    (b"\xce\xfa\xed\xfe", "macho", "uint32(0) == 0xFEEDFACE"),
    (b"\xca\xfe\xba\xbe", "macho_fat_or_class", "uint32(0) == 0xBEBAFECA"),
    (b"Rar!\x1a\x07", "rar", "uint32(0) == 0x21726152"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "uint16(0) == 0x7A37"),
    (b"\x1f\x8b", "gzip", "uint16(0) == 0x8B1F"),
    (b"dex\n", "dex", "uint32(0) == 0x0A786564"),
]

_SCRIPT_HINTS = {
    "powershell": ("powershell", "invoke-expression", "iex ", "$env:", "-encodedcommand", "frombase64string"),
    "vbscript": ("wscript.", "createobject(", "dim ", "end sub"),
    "javascript": ("function(", "var ", "eval(", "activexobject", "wscript.shell"),
    "batch": ("@echo off", "set ", "goto ", "%~dp0"),
    "shell": ("#!/bin/sh", "#!/bin/bash", "chmod +x", "wget ", "curl "),
    "python": ("import os", "import sys", "def ", "subprocess"),
    "html": ("<html", "<script", "<body"),
}


@dataclass
class FileType:
    kind: str                     # pe, elf, pdf, zip, office_openxml, script, text, data ...
    description: str
    magic_condition: str | None   # YARA shartida ishlatiladigan tekshiruv


def shannon_entropy(data: bytes) -> float:
    """Shennon entropiyasi (0..8). 7.2 dan yuqori — siqilgan/shifrlangan ma'lumot belgisi."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:8192]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample)


def detect_file_type(data: bytes) -> FileType:
    for prefix, kind, cond in _MAGIC:
        if data.startswith(prefix):
            if kind == "zip":
                return _zip_subtype(data, cond)
            if kind == "pe":
                return FileType("pe", "PE (Windows executable)", cond)
            return FileType(kind, kind.upper(), cond)

    if _printable_ratio(data) > 0.95:
        head = data[:16384].decode("latin-1").lower()
        for lang, hints in _SCRIPT_HINTS.items():
            if sum(1 for h in hints if h in head) >= 2 or (lang in ("shell",) and head.startswith("#!")):
                return FileType("script", f"Script ({lang})", None)
        return FileType("text", "Matn fayli", None)
    return FileType("data", "Noma'lum binar ma'lumot", None)


def _zip_subtype(data: bytes, cond: str | None) -> FileType:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist()[:500])
    except zipfile.BadZipFile:
        return FileType("zip", "ZIP arxivi (buzilgan)", cond)
    if any(n.startswith("word/") for n in names):
        return FileType("office_openxml", "MS Word (DOCX/DOCM)", cond)
    if any(n.startswith("xl/") for n in names):
        return FileType("office_openxml", "MS Excel (XLSX/XLSM)", cond)
    if any(n.startswith("ppt/") for n in names):
        return FileType("office_openxml", "MS PowerPoint (PPTX)", cond)
    if "AndroidManifest.xml" in names:
        return FileType("apk", "Android APK", cond)
    if "META-INF/MANIFEST.MF" in names:
        return FileType("jar", "Java JAR", cond)
    return FileType("zip", "ZIP arxivi", cond)
