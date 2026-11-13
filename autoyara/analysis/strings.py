"""Binar fayldan satrlarni ajratish va ularni IOC turlariga tasniflash.

ASCII va UTF-16LE ("wide") satrlar alohida ajratiladi, chunki YARA'da ular
`ascii` / `wide` modifikatorlari bilan qidiriladi.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_STRING_LEN = 512          # undan uzun satrlar qisqartiriladi
MAX_STRINGS = 40000           # juda katta fayllarda xotirani himoya qilish

# Shubhali Windows API nomlari (satr sifatida uchrasa — dinamik yuklash belgisi)
SUSPICIOUS_APIS: dict[str, str] = {}
_API_GROUPS = {
    "injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "SetThreadContext", "GetThreadContext",
        "QueueUserAPC", "NtQueueApcThread", "RtlCreateUserThread", "NtCreateThreadEx",
        "NtWriteVirtualMemory", "ResumeThread", "OpenProcess", "VirtualProtectEx",
    ],
    "keylogging": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
                   "GetForegroundWindow", "GetKeyboardState"],
    "anti_analysis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                      "OutputDebugStringA", "GetTickCount", "QueryPerformanceCounter",
                      "NtSetInformationThread"],
    "persistence": ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
                    "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
                    "NetScheduleJobAdd"],
    "network": ["InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
                "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW",
                "HttpOpenRequestA", "HttpOpenRequestW", "InternetReadFile", "URLDownloadToFileA",
                "URLDownloadToFileW", "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
                "WSAStartup", "gethostbyname", "getaddrinfo"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
               "CryptGenKey", "CryptImportKey", "BCryptEncrypt", "BCryptDecrypt", "CryptStringToBinaryA"],
    "execution": ["WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
                  "CreateProcessA", "CreateProcessW", "CreateProcessAsUserA", "CreateProcessAsUserW"],
    "evasion": ["VirtualAlloc", "VirtualProtect", "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
                "LdrLoadDll", "LdrGetProcedureAddress"],
    "discovery": ["GetComputerNameA", "GetComputerNameW", "GetUserNameA", "GetUserNameW",
                  "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
                  "Process32FirstW", "Process32NextW", "EnumProcesses"],
    "credential": ["CredEnumerateA", "CredEnumerateW", "CryptUnprotectData", "LsaRetrievePrivateData",
                   "MiniDumpWriteDump"],
}
for _grp, _names in _API_GROUPS.items():
    for _n in _names:
        SUSPICIOUS_APIS[_n] = _grp

# Tasniflash uchun muntazam ifodalar (tartib muhim: birinchi mos kelgan tur olinadi)
_TLDS = (
    "com|net|org|info|biz|ru|su|cn|xyz|top|io|cc|tk|pw|club|online|site|space|live|me|"
    "uz|de|uk|fr|nl|br|in|kr|jp|ir|ua|kz|tr|onion|ws|to|ly|link|click|shop|store|win|bid|"
    "tech|app|dev|cloud|host|website|icu|vip|work|ga|ml|cf|gq"
)
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("url", re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>]{4,}")),
    ("pdb", re.compile(r"(?i)[^\s\"]*\.pdb\b")),
    ("crypto_wallet", re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|"
                                 r"4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}|0x[a-fA-F0-9]{40})\b")),
    ("email", re.compile(r"\b[\w.+-]{2,}@[\w-]{2,}\.[\w.-]{2,}\b")),
    ("ip", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
                      r"(?::\d{2,5})?\b")),
    ("registry", re.compile(r"(?i)(?:\bHKEY_[A-Z_]+|\bHK(?:LM|CU|CR|U)\b|\bSOFTWARE\\|\bSYSTEM\\CurrentControlSet|"
                            r"CurrentVersion\\(?:Run|Policies|Winlogon|Explorer))")),
    ("mutex", re.compile(r"(?i)^(?:Global|Local|Session\\\d+)\\[^\\]{3,}$|mutex")),
    ("user_agent", re.compile(r"(?i)mozilla/\d\.\d|user-agent:|\bcurl/\d|\bwget/\d")),
    ("command", re.compile(r"(?i)(?:\bcmd(?:\.exe)?\s+/[ck]\b|\bpowershell(?:\.exe)?\b|\bschtasks\b|\bvssadmin\b|"
                           r"\bbcdedit\b|\bwmic\b|\breg(?:\.exe)?\s+(?:add|delete)\b|\bnet\s+(?:user|localgroup|stop)\b|"
                           r"\brundll32\b|\bregsvr32\b|\bcertutil\b|\bbitsadmin\b|\bmshta\b|\btaskkill\b|"
                           r"\bwevtutil\b|\bchmod\s+\+x|/bin/(?:ba)?sh\b|\bcrontab\b|\biptables\b)")),
    ("ransom", re.compile(r"(?i)(?:your (?:files|documents|data) (?:have been|are|were) encrypted|"
                          r"decrypt(?:ion)? (?:key|tool|software)|\bransom\b|bitcoin|\.onion\b|"
                          r"recover your files|readme.*\.txt|how_to_decrypt|tor browser)")),
    ("filepath", re.compile(r"(?i)(?:\b[a-z]:\\[^\s\"<>|*?]{3,}|%(?:appdata|temp|tmp|programdata|"
                            r"userprofile|windir|systemroot|localappdata|public)%[^\s\"<>|]*|"
                            r"\\(?:appdata|temp|startup|system32|syswow64)\\[^\s\"<>|]*|"
                            r"(?:^|\s)/(?:tmp|etc|var|dev/shm|usr|bin|proc)/[^\s\"<>]+)")),
    ("domain", re.compile(rf"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS})\b")),
    ("base64", re.compile(r"^(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")),
    ("format_string", re.compile(r"%(?:\d+)?(?:l?[sdxuSc]|ls|I64d|llu|p)")),
]

_FILE_EXT_RE = re.compile(r"(?i)\.(?:dll|exe|sys|drv|ocx|cpl|scr|tmp|dat|bin|log|ini|txt|doc|xls|ppt|pdf)$")
_KNOWN_LIB_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "digicert.com", "verisign.com",
    "symantec.com", "globalsign.com", "sectigo.com", "usertrust.com", "comodoca.com",
    "w3.org", "xmlsoap.org", "openssl.org", "python.org", "gnu.org", "apache.org",
}


@dataclass
class ExtractedString:
    value: str
    encodings: set[str] = field(default_factory=set)    # {"ascii"} / {"wide"} / ikkalasi
    offset: int = 0                                      # birinchi uchragan joyi
    count: int = 1                                       # faylda necha marta uchraydi
    category: str = "generic"
    api_group: str | None = None

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "encodings": sorted(self.encodings),
            "offset": self.offset,
            "count": self.count,
            "category": self.category,
            "api_group": self.api_group,
        }


def classify_string(value: str) -> tuple[str, str | None]:
    """Satr turini aniqlaydi: (kategoriya, api_guruhi)."""
    if value in SUSPICIOUS_APIS:
        return "api", SUSPICIOUS_APIS[value]
    for name, pattern in _PATTERNS:
        if not pattern.search(value):
            continue
        if name == "domain":
            m = pattern.search(value)
            dom = m.group(0).lower() if m else ""
            if _FILE_EXT_RE.search(dom) or any(dom.endswith(d) for d in _KNOWN_LIB_DOMAINS):
                continue
        if name == "ip":
            m = pattern.search(value)
            ip = m.group(0).split(":")[0] if m else ""
            # versiya raqamlari (1.0.0.0, 6.1.7600.16385 ...) va xizmat manzillarini chiqarib tashlash
            if ip in ("0.0.0.0", "255.255.255.255") or re.search(r"(?i)version|\bv\d", value):
                continue
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value) and ip.split(".")[0] in ("0", "1", "2", "3", "4",
                                                                                      "5", "6", "10"):
                # "6.1.7601.17514" kabi versiyalar
                parts = value.split(".")
                if any(len(p) > 3 for p in parts) or int(parts[1]) < 10:
                    continue
        if name == "mutex" and len(value) > 120:
            continue
        if name == "base64":
            # CamelCase API nomlari (AssignProcessToJobObject) base64 emas
            if len(set(value)) < 10 or not re.search(r"[0-9+/]", value) or value.isalpha():
                continue
        if name == "pdb" and not value.lower().endswith(".pdb"):
            continue
        if name == "url" and _is_known_lib_url(value):
            continue
        return name, None
    return "generic", None


def extract_strings(data: bytes, min_len: int = 6, max_strings: int = MAX_STRINGS) -> list[ExtractedString]:
    """ASCII va UTF-16LE satrlarni ajratadi, takrorlarini birlashtiradi va tasniflaydi."""
    found: dict[str, ExtractedString] = {}
    ascii_re = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    wide_re = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len)

    def _add(value: str, enc: str, off: int) -> None:
        value = value.strip("\t ")
        if len(value) < min_len:
            return
        if len(value) > MAX_STRING_LEN:
            value = value[:MAX_STRING_LEN]
        item = found.get(value)
        if item is None:
            if len(found) >= max_strings:
                return
            found[value] = ExtractedString(value=value, encodings={enc}, offset=off)
        else:
            item.encodings.add(enc)
            item.count += 1

    for m in ascii_re.finditer(data):
        _add(m.group().decode("ascii"), "ascii", m.start())
    for m in wide_re.finditer(data):
        _add(m.group().decode("utf-16le"), "wide", m.start())

    result = sorted(found.values(), key=lambda s: s.offset)
    for s in result:
        s.category, s.api_group = classify_string(s.value)
    return result


_URL_HOST_RE = re.compile(r"(?i)^[a-z]+://(?:[^@/\s]*@)?([^/:?#\s]+)")
# Sertifikat (ASN.1) ichidagi URL'lar oxiriga yopishib qoladigan "0A", "0\" kabi qoldiqlar
_URL_TAIL_JUNK_RE = re.compile(r"(?:0[\x20-\x7e]?|[)\]}>,;.'\"]+)$")
# IOC sifatida satrning faqat mos kelgan qismini olish kerak bo'lgan turlar
_EXTRACT_MATCH = {"url", "ip", "email", "domain", "crypto_wallet"}


def _is_known_lib_url(value: str) -> bool:
    m = _PATTERNS[0][1].search(value)
    if not m:
        return False
    h = _URL_HOST_RE.match(m.group(0))
    host = h.group(1).lower() if h else ""
    host = re.sub(r"(\.[a-z]{2,})0.?$", r"\1", host)   # "digicert.com0A" -> "digicert.com"
    return any(host == d or host.endswith("." + d) for d in _KNOWN_LIB_DOMAINS)


def clean_ioc(category: str, value: str) -> str:
    """Satrdan IOC'ning o'zini ajratib oladi (masalan butun qatordan faqat URL)."""
    if category not in _EXTRACT_MATCH:
        return value
    pattern = dict(_PATTERNS)[category]
    m = pattern.search(value)
    if not m:
        return value
    ioc = m.group(0)
    if category == "url":
        host = _URL_HOST_RE.match(ioc)
        # "http://host.com0A" — xost oxiridagi qoldiqni olib tashlash
        if host and re.search(r"\.[a-z]{2,}0[\x20-\x7e]?$", host.group(1), re.I) and ioc.endswith(host.group(1)):
            ioc = _URL_TAIL_JUNK_RE.sub("", ioc)
        ioc = ioc.rstrip(".,;)'\"]}>")
    return ioc


def group_iocs(strings: list[ExtractedString]) -> dict[str, list[str]]:
    """Tasniflangan satrlarni IOC guruhlariga yig'adi (hisobot uchun)."""
    out: dict[str, list[str]] = {}
    for s in strings:
        if s.category in ("generic", "format_string"):
            continue
        ioc = clean_ioc(s.category, s.value)
        bucket = out.setdefault(s.category, [])
        if ioc not in bucket:
            bucket.append(ioc)
    return out
