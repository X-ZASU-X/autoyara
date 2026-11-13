"""Toza (goodware) satrlar bazasi — false-positive'larni oldini olish uchun.

yarGen g'oyasi: zararli namunadagi satr oddiy dasturlarda ham uchrasa,
u YARA qoidasi uchun yaroqsiz. `autoyara goodware build <papka>` buyrug'i
toza fayllardan satrlarni yig'ib, siqilgan JSON bazaga saqlaydi.
"""

from __future__ import annotations

import gzip
import json
import os
import re
from pathlib import Path
from typing import Callable, Iterable

from autoyara.analysis.strings import extract_strings

# Deyarli har bir PE/runtime'da uchraydigan satrlar (o'rnatilgan minimal ro'yxat)
BUILTIN_COMMON: set[str] = {
    "!This program cannot be run in DOS mode.", "This program cannot be run in DOS mode.",
    "This program must be run under Win32", "Rich", "kernel32.dll", "KERNEL32.dll", "KERNEL32.DLL",
    "user32.dll", "USER32.dll", "advapi32.dll", "ADVAPI32.dll", "ntdll.dll", "msvcrt.dll",
    "shell32.dll", "SHELL32.dll", "ole32.dll", "oleaut32.dll", "ws2_32.dll", "WS2_32.dll",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExW", "GetModuleHandleA",
    "GetModuleHandleW", "ExitProcess", "GetLastError", "SetLastError", "HeapAlloc", "HeapFree",
    "GetProcessHeap", "VirtualAlloc", "VirtualFree", "GetCurrentProcess", "GetCurrentThreadId",
    "GetCurrentProcessId", "QueryPerformanceCounter", "GetSystemTimeAsFileTime", "GetTickCount",
    "IsDebuggerPresent", "UnhandledExceptionFilter", "SetUnhandledExceptionFilter",
    "TerminateProcess", "IsProcessorFeaturePresent", "InitializeSListHead", "GetStartupInfoW",
    "GetModuleFileNameA", "GetModuleFileNameW", "MultiByteToWideChar", "WideCharToMultiByte",
    "CloseHandle", "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "Sleep",
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
    "InitializeCriticalSectionAndSpinCount", "TlsAlloc", "TlsGetValue", "TlsSetValue", "TlsFree",
    "GetStdHandle", "GetFileType", "GetCommandLineA", "GetCommandLineW", "GetEnvironmentStringsW",
    "FreeEnvironmentStringsW", "RtlUnwind", "RtlCaptureContext", "RtlLookupFunctionEntry",
    "RtlVirtualUnwind", "RaiseException", "FlsAlloc", "FlsGetValue", "FlsSetValue", "FlsFree",
    "GetACP", "GetOEMCP", "GetCPInfo", "LCMapStringW", "GetStringTypeW", "FreeLibrary",
    "Microsoft Visual C++ Runtime Library", "Runtime Error!", "<program name unknown>",
    "R6016- not enough space for thread data", "bad allocation", "bad exception",
    "Unknown exception", "bad array new length", "string too long", "invalid string position",
    "vector<T> too long", "Assertion failed!", "mscoree.dll", "CorExitProcess", "_CorExeMain",
    "_CorDllMain", "GetLocaleInfoW", "CompareStringW", "SetStdHandle", "FlushFileBuffers",
    "GetConsoleMode", "GetConsoleCP", "WriteConsoleW", "SetFilePointerEx", "HeapSize", "HeapReAlloc",
    "GetModuleHandleExW", "AreFileApisANSI", "EncodePointer", "DecodePointer",
    "api-ms-win-core-synch-l1-2-0.dll", "api-ms-win-core-fibers-l1-1-1.dll",
    "SystemFunction036", "http://schemas.microsoft.com/SMI/2005/WindowsSettings",
    "urn:schemas-microsoft-com:asm.v1", "urn:schemas-microsoft-com:asm.v3",
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">",
    "</assembly>", "</trustInfo>", "</security>", "</requestedPrivileges>",
    "<requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>",
    "http://www.microsoft.com/pki/certs", "http://crl.microsoft.com/pki/crl/products",
    "http://ocsp.digicert.com", "http://www.digicert.com/CPS", "GCC: (GNU)", "Mingw-w64 runtime failure:",
    "libgcc_s_dw2-1.dll", "__gmon_start__", "_ITM_registerTMCloneTable", "_ITM_deregisterTMCloneTable",
    "__cxa_finalize", "GLIBC_2.2.5", "libc.so.6", ".shstrtab", ".gnu.version", ".eh_frame",
}

# Kompilyator/runtime artefaktlari uchun shablonlar
_COMMON_PATTERNS = [
    re.compile(r"^\.(?:text|rdata|data|rsrc|reloc|idata|pdata|bss|tls|CRT|xdata|edata|gfids|giats|00cfg)(?:\$\w+)*$", re.I),   # linker bo'lim nomlari: .CRT$XCA, .text$mn
    re.compile(r"^(?:api-ms-win|ext-ms-win)-[\w-]+\.dll$", re.I),
    re.compile(r"^__?(?:imp_|C_specific_handler|security_|scrt_|acrt_|vcrt)"),
    re.compile(r"^_{1,2}[a-z][a-z0-9_]*$"),                                       # CRT: _initialize_onexit_table
    re.compile(r"^(?:vcruntime|msvcp|msvcr|ucrtbase|concrt|mfc|vcomp)\d*[d_]?\w*\.dll$", re.I),  # VC++ runtime
    # VERSIONINFO resursining standart kalitlari
    re.compile(r"^(?:VS_VERSION_INFO|StringFileInfo|VarFileInfo|Translation|CompanyName|FileDescription|"
               r"FileVersion|InternalName|LegalCopyright|LegalTrademarks|OriginalFilename|ProductName|"
               r"ProductVersion|Comments|PrivateBuild|SpecialBuild|Assembly Version)$"),
    re.compile(r"^(?:GLIBC|GLIBCXX|CXXABI)_[\d.]+$"),
    # MSVC CRT (VC6 ... VS2019) runtime xato xabarlari — shu kompilyatordagi har bir dasturda bor
    re.compile(r"^(?:R6\d{3}\s*)?- (?:not enough space for|unable to|unexpected|floating point not loaded|"
               r"pure virtual function call|attempt to|CRT not initialized|Attempt to)", re.I),
    re.compile(r"^(?:runtime error|TLOSS error|SING error|DOMAIN error|OVERFLOW error|UNDERFLOW error|"
               r"abnormal program termination|Runtime Error!|Program:|__GLOBAL_HEAP_SELECTED|"
               r"__MSVCRT_HEAP_SELECT|GetLastActivePopup|GetActiveWindow|MessageBox[AW]|"
               r"GetProcessWindowStation|GetUserObjectInformation[AW]|"
               r"Microsoft Visual C\+\+ Runtime Library|R6\d{3})\s*$", re.I),
    re.compile(r"^[A-Za-z]:\\(?:a\\_work|dd\\|agent\\_work|vctools)\\", re.I),  # MSVC build yo'llari
    re.compile(r"^(?:\s*<[^>]+>\s*)+$"),                                           # manifest XML qatorlari
    # Ilova manifesti (RT_MANIFEST) bo'laklari
    re.compile(r"(?i)xmlns|assemblyIdentity|publicKeyToken|processorArchitecture|requestedExecutionLevel|"
               r"requestedPrivileges|supportedOS\s+Id|</?(?:dependency|dependentAssembly|trustInfo|"
               r"compatibility|windowsSettings|application|asmv\d)\b"),
    # Authenticode sertifikat zanjiri (CA nomlari, CRL/OCSP manzillari)
    re.compile(r"(?i)digicert|verisign|globalsign|sectigo|comodo|thawte|entrust|usertrust|"
               r"certification authority|code ?signing|time ?stamp(?:ing)?\s+(?:CA|service|responder)|"
               r"root (?:CA|certificate)|\.cr[lt]0|/(?:crl|ocsp|cps|repository)\b"),
]


def is_common_string(value: str) -> bool:
    if value in BUILTIN_COMMON:
        return True
    return any(p.search(value) for p in _COMMON_PATTERNS)


class GoodwareDB:
    """Toza fayllar satrlari to'plami."""

    def __init__(self, strings: Iterable[str] = (), files: int = 0, source: str = ""):
        self.strings: set[str] = set(strings)
        self.files = files
        self.source = source

    def __contains__(self, value: str) -> bool:
        return value in self.strings or is_common_string(value)

    def __len__(self) -> int:
        return len(self.strings)

    @classmethod
    def empty(cls) -> "GoodwareDB":
        return cls()

    @classmethod
    def load(cls, path: str | os.PathLike) -> "GoodwareDB":
        p = Path(path).expanduser()
        opener = gzip.open if p.suffix == ".gz" else open
        with opener(p, "rt", encoding="utf-8") as fh:
            obj = json.load(fh)
        return cls(obj.get("strings", []), obj.get("files", 0), str(p))

    def save(self, path: str | os.PathLike) -> Path:
        p = Path(path).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        opener = gzip.open if p.suffix == ".gz" else open
        with opener(p, "wt", encoding="utf-8") as fh:
            json.dump({"version": 1, "files": self.files, "strings": sorted(self.strings)}, fh)
        return p

    @classmethod
    def build(
        cls,
        directory: str | os.PathLike,
        min_len: int = 6,
        max_files: int = 5000,
        max_file_mb: int = 32,
        progress: Callable[[int, str], None] | None = None,
    ) -> "GoodwareDB":
        db = cls(source=str(directory))
        for path in iter_files(directory, max_files=max_files, max_file_mb=max_file_mb):
            try:
                data = path.read_bytes()
            except OSError:
                continue
            for s in extract_strings(data, min_len=min_len):
                db.strings.add(s.value)
            db.files += 1
            if progress:
                progress(db.files, str(path))
        return db


SCAN_LIST_FACTOR = 50     # ro'yxatga olinadigan fayllar chegarasi = max_files * shu son


def select_files(directory: str | os.PathLike, max_files: int = 5000,
                 max_file_mb: int = 32) -> tuple[list[Path], int]:
    """Papkadagi oddiy fayllardan (simlink'larsiz) ko'pi bilan `max_files` tasini tanlaydi.

    Fayllar ko'p bo'lsa, birinchi N tasi EMAS, butun papka bo'ylab teng oraliqda tanlanadi:
    aks holda (masalan System32'da) faqat alifbo boshidagi fayllar va ildiz papka tekshirilib,
    natija noxolis bo'lib qoladi. Tanlov deterministik — natijalarni solishtirish mumkin.
    Qaytaradi: (tanlangan fayllar, jami mos fayllar soni)."""
    root = Path(directory).expanduser()
    if root.is_file():
        return [root], 1
    limit = max_file_mb * 1024 * 1024
    cap = max(max_files, 1) * SCAN_LIST_FACTOR
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs.sort(key=str.lower)
        for name in sorted(files, key=str.lower):
            p = Path(dirpath) / name
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                size = p.stat().st_size
            except OSError:
                continue
            if 0 < size <= limit:
                found.append(p)
        if len(found) >= cap:
            break
    total = len(found)
    if total <= max_files:
        return found, total
    step = total / max_files
    return [found[int(i * step)] for i in range(max_files)], total


def iter_files(directory: str | os.PathLike, max_files: int = 5000, max_file_mb: int = 32):
    """`select_files` natijasi bo'yicha fayllarni birma-bir qaytaradi."""
    yield from select_files(directory, max_files, max_file_mb)[0]
