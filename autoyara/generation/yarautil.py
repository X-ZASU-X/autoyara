"""YARA matni bilan ishlash uchun yordamchi funksiyalar.

- satrni YARA formatiga xavfsiz yozish (escape)
- qoida nomini to'g'rilash
- LLM javobidan qoida matnini ajratib olish
- qoidaning `strings:` bo'limidagi satr ta'riflarini o'qish (validatsiya uchun)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from autoyara.analysis.strings import SUSPICIOUS_APIS

_RULE_NAME_BAD = re.compile(r"[^A-Za-z0-9_]")


def yara_escape(value: str) -> str:
    """Matnni YARA qo'shtirnoqli satriga aylantiradi: \\ " \\t \\n va boshqa
    ko'rinmaydigan belgilar \\xHH ko'rinishida yoziladi."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        elif code > 0x7E:
            # YARA matn satrlari baytlar ketma-ketligi; ASCII bo'lmagan belgini UTF-8 baytlari bilan yozamiz
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
        else:
            out.append(ch)
    return "".join(out)


_TOKEN_RE = re.compile(r"[\w.$@-]+")
_IPV4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?")
WEAK_MIN_LEN = 12          # bundan qisqa satr yolg'iz o'zi dalil bo'la olmaydi
WEAK_TOKEN_MIN_LEN = 16    # bo'shliqsiz bitta "so'z" (DLL1.dll, DLL2ReturnJ) uchun


def is_weak_standalone(value: str) -> bool:
    """Bu satrning YOLG'IZ o'zi qoidani ishga tushirishi xavflimi?

    Qisqa satrlar ("DLL1.dll") va bitta identifikatordan iborat nomlar boshqa,
    bog'liq bo'lmagan fayllarda ham uchrab qoladi. IP manzillar istisno.
    """
    if _IPV4_RE.fullmatch(value):
        return False
    if value in SUSPICIOUS_APIS:
        # Windows API nomi ("NetScheduleJobAdd") uzun bo'lsa ham minglab toza dasturlarda bor
        return True
    if len(value) < WEAK_MIN_LEN:
        return True
    return bool(_TOKEN_RE.fullmatch(value)) and len(value) < WEAK_TOKEN_MIN_LEN


def safe_rule_name(*parts: str) -> str:
    """Bo'laklardan YARA qoidasi uchun yaroqli nom yasaydi (harf bilan boshlanadi, ≤128 belgi)."""
    raw = "_".join(p for p in parts if p)
    name = _RULE_NAME_BAD.sub("_", raw)
    name = re.sub(r"_+", "_", name).strip("_")
    if not name or not name[0].isalpha():
        name = "R_" + name
    return name[:128]


def extract_rule_text(response: str) -> str:
    """LLM javobidan YARA qoidasi(lar)ini ajratib oladi.

    Avval ```yara ... ``` blokini qidiradi; bo'lmasa birinchi `import`/`rule`
    so'zidan oxirgi `}` gacha bo'lgan qismni oladi.
    """
    if not response:
        return ""
    blocks = re.findall(r"```[ \t]*(?:yara|yar)?[ \t]*\r?\n(.*?)```", response, re.S | re.I)
    for block in blocks:
        if re.search(r"\brule\s+\w+", block):
            return block.strip() + "\n"
    m = re.search(r"(?m)^\s*(?:import\s+\"|(?:private\s+|global\s+)*rule\s+\w+)", response)
    if not m:
        return ""
    end = response.rfind("}")
    if end <= m.start():
        return ""
    return response[m.start():end + 1].strip() + "\n"


@dataclass
class StringDef:
    """Qoidadagi bitta satr ta'rifi: `$s1 = "abc" ascii wide`."""
    rule: str          # qaysi qoidaga tegishli
    identifier: str    # "$s1" (anonim bo'lsa "$")
    kind: str          # text | hex | regex
    value: str         # qo'shtirnoqlar/qavslar bilan birga asl ko'rinishi
    modifiers: str     # "ascii wide nocase" ...

    @property
    def source(self) -> str:
        return f"{self.identifier} = {self.value} {self.modifiers}".rstrip()

    def text_value(self) -> str | None:
        """Matn satrining escape'lardan tozalangan qiymati (faqat kind == text uchun)."""
        if self.kind != "text":
            return None
        return _unescape(self.value[1:-1])


def _unescape(s: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt == "x" and i + 4 <= len(s):
                try:
                    out.append(chr(int(s[i + 2:i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            out.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_comments(text: str) -> str:
    """// va /* */ izohlarini olib tashlaydi (satrlar ichidagilarni saqlagan holda)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_RULE_HEAD = re.compile(r"(?m)^\s*(?:private\s+|global\s+)*rule\s+(\w+)[^{]*\{")
_MODIFIER_RE = re.compile(
    r"\s*(?:ascii|wide|nocase|fullword|private|"
    r"(?:xor|base64|base64wide)(?:\s*\([^)]*\))?)\b"
)


def parse_string_defs(rule_text: str) -> list[StringDef]:
    """Barcha qoidalardagi `strings:` bo'limini o'qiydi.

    To'liq YARA parseri emas, lekin LLM yozadigan oddiy qoidalar uchun yetarli:
    matn ("..."), hex ({ ... }) va regex (/.../) satrlarini taniydi.
    """
    defs: list[StringDef] = []
    for rule, sections in _rule_sections(rule_text):
        for name, section in sections:
            if name == "strings":
                defs.extend(_parse_section(rule, section))
    return defs


_SECTION_KW = re.compile(r"(meta|strings|condition)\s*:")


def _rule_sections(rule_text: str) -> list[tuple[str, list[tuple[str, str]]]]:
    """Har bir qoida uchun [(bo'lim_nomi, matni), ...] qaytaradi.

    Kalit so'zlar (`meta:`, `strings:`, `condition:`) qo'shtirnoq ichida bo'lmasa, qatorning
    istalgan joyida taniladi — bir qatorda yozilgan qoidalar ham to'g'ri o'qiladi.
    """
    text = _strip_comments(rule_text)
    heads = list(_RULE_HEAD.finditer(text))
    out = []
    for idx, head in enumerate(heads):
        body_end = heads[idx + 1].start() if idx + 1 < len(heads) else len(text)
        body = text[head.end():body_end]
        marks: list[tuple[str, int, int]] = []     # (nom, kalit so'z boshi, bo'lim boshi)
        i, n, in_str = 0, len(body), False
        while i < n:
            ch = body[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                i += 1
                continue
            if not (i and (body[i - 1].isalnum() or body[i - 1] in "_$")):
                m = _SECTION_KW.match(body, i)
                if m:
                    marks.append((m.group(1), i, m.end()))
                    i = m.end()
                    continue
            i += 1
        sections = []
        for k, (name, _kw, start) in enumerate(marks):
            if k + 1 < len(marks):
                chunk = body[start:marks[k + 1][1]]
            else:   # oxirgi bo'lim: qoidaning yopuvchi '}' qavsi kirmasin
                chunk = re.sub(r"\}\s*$", "", body[start:])
            sections.append((name, chunk))
        out.append((head.group(1), sections))
    return out


def section_text(rule_text: str, name: str) -> str | None:
    """Barcha qoidalardagi `name` bo'limlari matni (bo'lim umuman yo'q bo'lsa None)."""
    parts = [s for _r, secs in _rule_sections(rule_text) for n, s in secs if n == name]
    return "\n".join(parts) if parts else None


def _parse_section(rule: str, section: str) -> list[StringDef]:
    out: list[StringDef] = []
    i, n = 0, len(section)
    while i < n:
        m = re.compile(r"(\$\w*)\s*=\s*").search(section, i)
        if not m:
            break
        ident = m.group(1)
        j = m.end()
        if j >= n:
            break
        opener = section[j]
        if opener == '"':
            k = j + 1
            while k < n and section[k] != '"':
                k += 2 if section[k] == "\\" else 1
            value, kind, k = section[j:k + 1], "text", k + 1
        elif opener == "{":
            k = section.find("}", j)
            k = n - 1 if k == -1 else k
            value, kind, k = section[j:k + 1], "hex", k + 1
        elif opener == "/":
            k = j + 1
            while k < n and section[k] != "/":
                k += 2 if section[k] == "\\" else 1
            k += 1
            while k < n and section[k] in "is":
                k += 1
            value, kind = section[j:k], "regex"
        else:
            i = j
            continue
        mods: list[str] = []
        while True:
            mm = _MODIFIER_RE.match(section, k)
            if not mm:
                break
            mods.append(mm.group(0).strip())
            k = mm.end()
        out.append(StringDef(rule, ident, kind, value, " ".join(mods)))
        i = k
    return out


def rule_names(rule_text: str) -> list[str]:
    return [m.group(1) for m in _RULE_HEAD.finditer(_strip_comments(rule_text))]


# ---------------------------------------------------------------------- modullar (pe, math ...)
YARA_MODULES = ("pe", "elf", "math", "hash", "dotnet", "time", "console", "string", "macho", "dex", "lnk")
_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')
_MODULE_USE = re.compile(r"(?<![\w$.])(" + "|".join(YARA_MODULES) + r")\.(\w+)")
_IMPORT_RE = re.compile(r'(?m)^\s*import\s+"(\w+)"')


def module_references(rule_text: str) -> list[tuple[str, str]]:
    """Shartlarda ishlatilgan `modul.maydon` juftlari (takrorlarsiz, tartib saqlanadi).

    Qo'shtirnoqdagi matnlar ("kernel32.dll") hisobga olinmaydi."""
    cond = section_text(rule_text, "condition") or ""
    cond = _STRING_LITERAL.sub('""', cond)
    seen: dict[tuple[str, str], None] = {}
    for m in _MODULE_USE.finditer(cond):
        seen.setdefault((m.group(1), m.group(2)), None)
    return list(seen)


def imported_modules(rule_text: str) -> set[str]:
    return set(_IMPORT_RE.findall(_strip_comments(rule_text)))


def add_missing_imports(rule_text: str) -> tuple[str, list[str]]:
    """Shartda `pe.` / `math.` ... ishlatilgan, lekin `import` qilinmagan modullarni qo'shadi.

    LLM'lar (ayniqsa kichik lokal modellar) `import "pe"` qatorini tez-tez unutadi — bu
    mexanik xato, uni modelga qaytarib urinish sarflashdan ko'ra o'zimiz tuzatamiz.
    Qaytaradi: (yangi matn, qo'shilgan modullar)."""
    if not rule_text.strip():
        return rule_text, []
    have = imported_modules(rule_text)
    missing: list[str] = []
    for mod, _field in module_references(rule_text):
        if mod not in have and mod not in missing:
            missing.append(mod)
    if not missing:
        return rule_text, []
    header = "".join(f'import "{m}"\n' for m in missing)
    return header + ("" if have else "\n") + rule_text.lstrip("\n"), missing
