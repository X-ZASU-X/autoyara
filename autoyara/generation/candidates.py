"""YARA qoidasi uchun nomzod satrlarni tanlash va baholash.

G'oya: zararli namunaga XOS bo'lgan (ya'ni oddiy dasturlarda uchramaydigan)
va ma'noli satrlar yaxshi imzo bo'ladi. Har bir satrga ball qo'yiladi,
toza fayllarda (goodware) uchraydigan satrlar butunlay chiqarib tashlanadi.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, replace

from autoyara.analysis.filetype import shannon_entropy
from autoyara.analysis.goodware import GoodwareDB, is_common_string
from autoyara.analysis.strings import ExtractedString

# Kategoriya -> asosiy ball (qanchalik "o'ziga xos" ekanligi)
CATEGORY_WEIGHTS: dict[str, float] = {
    "pdb": 10, "url": 10, "crypto_wallet": 10, "ip": 9, "ransom": 9, "mutex": 8,
    "domain": 8, "email": 7, "command": 7, "user_agent": 6, "registry": 6,
    "custom_module": 7, "filepath": 5, "base64": 4, "format_string": 3, "api": 2, "generic": 1,
}
# Windows'ning standart modullari. Ro'yxatda yo'q DLL nomi (masalan "DLL1.dll") va undan import
# qilingan funksiyalar ("DLL1Print") namunaga xos dalil hisoblanadi ("custom_module").
KNOWN_SYSTEM_MODULES = {
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "gdi32.dll", "gdiplus.dll", "advapi32.dll",
    "shell32.dll", "shlwapi.dll", "ole32.dll", "oleaut32.dll", "olepro32.dll", "comctl32.dll", "comdlg32.dll",
    "ws2_32.dll", "wsock32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll", "netapi32.dll", "mpr.dll",
    "iphlpapi.dll", "dnsapi.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll", "secur32.dll", "sspicli.dll",
    "rpcrt4.dll", "psapi.dll", "version.dll", "winmm.dll", "userenv.dll", "wtsapi32.dll", "setupapi.dll",
    "imm32.dll", "uxtheme.dll", "dbghelp.dll", "imagehlp.dll", "msvcrt.dll", "msvcp60.dll", "mscoree.dll",
    "ucrtbase.dll", "winspool.drv", "sfc.dll", "sfc_os.dll", "ntoskrnl.exe", "hal.dll", "fltmgr.sys",
    "ndis.sys", "cfgmgr32.dll", "powrprof.dll", "shcore.dll", "dwmapi.dll", "msi.dll", "wintrust.dll",
    "wldap32.dll", "samlib.dll", "srvcli.dll", "activeds.dll", "mswsock.dll", "odbc32.dll", "riched20.dll",
    "msimg32.dll", "opengl32.dll", "d3d9.dll", "d3d11.dll", "dxgi.dll", "avicap32.dll", "msacm32.dll",
    "vssapi.dll", "taskschd.dll", "pdh.dll", "wevtapi.dll", "dbgeng.dll", "clbcatq.dll", "propsys.dll",
}
_MODULE_NAME_RE = re.compile(r"(?i)^[\w.-]+\.(?:dll|sys|ocx|drv|cpl)$")
IMAGE_RESOURCES = {"RT_ICON", "RT_CURSOR", "RT_BITMAP", "RT_GROUP_ICON", "RT_GROUP_CURSOR", "RT_ANICURSOR",
                   "RT_ANIICON"}
# Tasodifiy baytlardan ham "tasniflanib" chiqishi mumkin bo'lgan turlar ("%9uKjY" -> format_string,
# "/93]eB.me" -> domain). Ular uchun shovqin filtri ham qo'llanadi.
NOISE_PRONE_CATEGORIES = {"generic", "base64", "format_string", "domain"}
# Tasodifiy hudud tekshiruvi: satrning ikki tomonidagi oyna (bayt), entropiya chegarasi va
# shu uzunlikdan qisqa satrlargagina qo'llanadi (uzun o'qiladigan satr tasodifan chiqmaydi).
RANDOM_REGION_WINDOW = 256
RANDOM_REGION_ENTROPY = 7.0
RANDOM_REGION_MAX_LEN = 24
# Shu balldan yuqori satrlar "kuchli" ($x) hisoblanadi — bittasi ham yetarli dalil
STRONG_THRESHOLD = 9.0


@dataclass
class Candidate:
    value: str
    encodings: list[str]
    category: str
    score: float
    count: int = 1
    api_group: str | None = None

    @property
    def strong(self) -> bool:
        return self.score >= STRONG_THRESHOLD

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "encodings": self.encodings,
            "category": self.category,
            "score": round(self.score, 2),
            "count": self.count,
            "api_group": self.api_group,
        }


def _char_entropy(value: str) -> float:
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values()) if n else 0.0


def is_noise(value: str) -> bool:
    """Siqilgan/shifrlangan ma'lumotdan tasodifan chiqqan "axlat" satrmi?"""
    v = value.strip()
    if len(set(v)) <= 3:                                   # AAAAAA, @@@@@@, ......
        return True
    alnum = sum(ch.isalnum() for ch in v)
    if alnum / len(v) < 0.55:                              # asosan belgi va tinish
        return True
    if re.fullmatch(r"[\W\d_]+", v):                       # faqat raqam/belgi
        return True
    # Ikonka/rasm baytlari: "hhhhhhaaa^^^^XXVVV" — bir xil belgi ketma-ket ko'p takrorlanadi
    repeats = sum(1 for i in range(len(v) - 1) if v[i] == v[i + 1])
    if len(v) > 8 and repeats / (len(v) - 1) > 0.3:
        return True
    # Tasodifiy qisqa satrlar: kichik/katta harflar va belgilar aralash, so'z yo'q
    if len(v) < 12 and not re.search(r"[a-z]{3,}|[A-Z]{3,}|\d{3,}", v):
        return True
    if len(v) < 10 and _char_entropy(v) > 3.0 and not re.search(r"[aeiou]{1}[a-z]{2}", v.lower()):
        return True
    return False


def is_custom_module_name(value: str) -> bool:
    """"DLL1.dll" — ha; "kernel32.dll", "api-ms-win-...dll" — yo'q."""
    low = value.lower()
    if not _MODULE_NAME_RE.match(value) or low in KNOWN_SYSTEM_MODULES:
        return False
    return not (low.startswith(("api-ms-win-", "ext-ms-win-")) or is_common_string(value))


def _code_ranges(pe_info: dict | None) -> list[tuple[int, int]]:
    """Bajariladigan (X) bo'limlarning fayldagi bayt oraliqlari."""
    out = []
    for s in (pe_info or {}).get("sections", []):
        if "X" in s.get("flags", "") and s.get("raw_size") and s.get("raw_offset") is not None:
            out.append((s["raw_offset"], s["raw_offset"] + s["raw_size"]))
    return out


def _looks_like_text(value: str) -> bool:
    """Kod bo'limidagi satr haqiqiy matnmi? (Delphi kabi kompilyatorlar satrlarni kodda saqlaydi.)
    Kamida 8 belgi va 4+ harfli so'z (yoki bo'shliq bilan ajratilgan so'zlar) bo'lishi kerak."""
    if len(value) < 8:
        return False
    return bool(re.search(r"[A-Za-z][a-z]{3,}", value) or re.search(r"[A-Za-z]{3,} [A-Za-z]{2,}", value))


def _import_functions(pe_info: dict | None) -> tuple[set[str], set[str]]:
    """(nostandart DLL'lardan importlar, tizim DLL'laridan importlar)."""
    custom: set[str] = set()
    system: set[str] = set()
    for dll, names in ((pe_info or {}).get("imports") or {}).items():
        target = custom if is_custom_module_name(dll) else system
        target.update(n for n in names if not n.startswith("ord"))
    return custom, system


def _in_random_region(data: bytes, offset: int, length: int) -> bool:
    """Satr atrofidagi baytlar (satrning o'zisiz) tasodifiy ko'rinadimi?

    Haqiqiy satrlar odatda .rdata/.data kabi tartibli hududda turadi (entropiya < 6);
    shifrlangan/siqilgan blok ichidan "chiqqan" satr atrofida entropiya ~7.5+ bo'ladi.
    """
    w = RANDOM_REGION_WINDOW
    before = data[max(0, offset - w):offset]
    after = data[offset + length:offset + length + w]
    around = before + after
    if len(around) < w:            # fayl juda kichik — xulosa chiqarib bo'lmaydi
        return False
    return shannon_entropy(around) > RANDOM_REGION_ENTROPY


def score_string(s: ExtractedString) -> float:
    score = CATEGORY_WEIGHTS.get(s.category, 1.0)
    length = len(s.value)
    score += min(length, 48) / 16                           # uzunroq satr — o'ziga xosroq (0..3)
    if s.count > 20:
        score -= 1.5                                        # juda ko'p takrorlanadigan satr — jadval/to'ldiruvchi
    if s.category == "generic":
        if length < 8:
            score -= 1.0
        if re.search(r"[A-Za-z]{4,}", s.value) and " " in s.value:
            score += 1.0                                    # gaplar (xato xabarlari, yo'riqnomalar)
        if re.search(r"(?i)\b(?:bot|rat|stealer|loader|inject|payload|keylog|ransom|crypt|shell|"
                     r"backdoor|exploit|hack|steal|grab|beacon|implant|c2|panel|victim)", s.value):
            score += 2.5                                    # malware lug'atidagi so'zlar
    if s.category == "api" and s.api_group in ("injection", "credential", "keylogging"):
        score += 1.0
    return score


def excluded_ranges(pe_info: dict | None) -> list[tuple[int, int]]:
    """Satr olinmasligi kerak bo'lgan bayt oraliqlari (masalan, Authenticode sertifikati —
    u minglab toza dasturlarda bir xil bo'ladi)."""
    ranges: list[tuple[int, int]] = []
    if pe_info and pe_info.get("headers_size"):
        # PE sarlavhalari: DOS stub, bo'lim nomlari (".text", ".data") — har bir EXE'da bor
        ranges.append((0, pe_info["headers_size"]))
    cert = (pe_info or {}).get("certificate")
    if cert and cert.get("size"):
        ranges.append((cert["offset"], cert["offset"] + cert["size"]))
    # Rasm resurslari (ikonka, kursor, bitmap) — piksel baytlari tasodifiy "satr"lar beradi
    for res in (pe_info or {}).get("resources", []):
        if res.get("type") in IMAGE_RESOURCES and res.get("offset") is not None:
            ranges.append((res["offset"], res["offset"] + res["size"]))
    return ranges


def select_candidates(
    strings: list[ExtractedString],
    goodware: GoodwareDB | None = None,
    limit: int = 60,
    exclude: list[tuple[int, int]] | None = None,
    data: bytes | None = None,
    pe_info: dict | None = None,
) -> list[Candidate]:
    """Eng yaxshi `limit` ta nomzodni ball bo'yicha kamayish tartibida qaytaradi.

    `data` (namuna baytlari) berilsa, shifrlangan/siqilgan hududdan tasodifan chiqqan
    qisqa satrlar ham chiqarib tashlanadi. `pe_info` berilsa, nostandart DLL'lardan
    import qilingan funksiya nomlari ham "custom_module" deb baholanadi.
    """
    goodware = goodware or GoodwareDB.empty()
    exclude = exclude or []
    custom_funcs, system_funcs = _import_functions(pe_info)
    code_ranges = _code_ranges(pe_info)
    out: list[Candidate] = []
    for s in strings:
        v = s.value
        if len(v) < 5 or len(v) > 200:
            continue
        if any(a <= s.offset < b for a, b in exclude):
            continue
        if v in goodware or is_common_string(v):
            continue
        if s.category == "generic":
            if v in custom_funcs or is_custom_module_name(v):
                s = replace(s, category="custom_module")
            elif v in system_funcs or v.lower() in KNOWN_SYSTEM_MODULES:
                # Tizim DLL'i yoki undan oddiy import (NETAPI32.dll, GetStartupInfoA ...) —
                # har dasturda bor, import jadvali esa pe.imphash() bilan qamrab olinadi
                continue
            elif any(a <= s.offset < b for a, b in code_ranges) and not _looks_like_text(v):
                # Mashina kodi baytlari ("DSUVWh" = push ebx/esi/edi...), haqiqiy matn emas
                continue
        if s.category in NOISE_PRONE_CATEGORIES:
            if is_noise(v):
                continue
            if data is not None and len(v) < RANDOM_REGION_MAX_LEN and _in_random_region(data, s.offset, len(v)):
                continue
        out.append(Candidate(
            value=v,
            encodings=sorted(s.encodings),
            category=s.category,
            score=score_string(s),
            count=s.count,
            api_group=s.api_group,
        ))
    out.sort(key=lambda c: (-c.score, c.value))
    return _dedupe_substrings(out)[:limit]


def _dedupe_substrings(cands: list[Candidate]) -> list[Candidate]:
    """Boshqa (yuqoriroq balli) nomzodning ichida to'liq turgan satrlarni olib tashlaydi."""
    kept: list[Candidate] = []
    for c in cands:
        if any(c.value in k.value and c.value != k.value for k in kept):
            continue
        kept.append(c)
    return kept
