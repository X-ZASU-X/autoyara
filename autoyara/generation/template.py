"""LLM'siz (offline) YARA qoidasi yaratish — shablon asosida.

Ishlatiladi:
  * `llm.provider = "offline"` bo'lsa (API kalit/internet kerak emas);
  * LLM barcha urinishlarda yaroqli qoida bera olmasa — zaxira variant sifatida.
"""

from __future__ import annotations

import datetime as _dt
import math
from pathlib import PurePath

from autoyara.analysis.static import AnalysisReport
from autoyara.generation.candidates import Candidate
from autoyara.generation.yarautil import is_weak_standalone, safe_rule_name, yara_escape

MAX_STRONG = 8
MAX_NORMAL = 12


def default_rule_name(report: AnalysisReport) -> str:
    stem = PurePath(report.name).stem[:40] if report.name else "sample"
    return safe_rule_name("AutoYARA", stem, report.sha256[:8])


def filesize_limit(size: int) -> str:
    """Namuna hajmidan ~2 baravar katta chegarani YARA formatida qaytaradi."""
    limit = max(size * 2, 64 * 1024)
    if limit >= 1024 * 1024:
        return f"{math.ceil(limit / (1024 * 1024))}MB"
    return f"{math.ceil(limit / 1024)}KB"


def _modifiers(c: Candidate) -> str:
    enc = set(c.encodings)
    if enc == {"wide"}:
        return "wide"
    if enc == {"ascii", "wide"}:
        return "ascii wide"
    return "ascii"


def build_meta(report: AnalysisReport, author: str, generator: str, description: str = "") -> list[str]:
    desc = description or f"Avtomatik yaratilgan qoida: {report.name} ({report.file_type.description})"
    return [
        f'description = "{yara_escape(desc)}"',
        f'author = "{yara_escape(author)}"',
        f'date = "{_dt.date.today().isoformat()}"',
        f'hash = "{report.sha256}"',
        f'generator = "{yara_escape(generator)}"',
    ]


def build_template_rule(
    report: AnalysisReport,
    candidates: list[Candidate],
    author: str = "AutoYARA",
    rule_name: str | None = None,
    use_imphash: bool = True,
    use_entry_point: bool = True,
) -> str:
    """Nomzod satrlar + fayl tuzilmasidan YARA qoidasi yasaydi.

    `use_imphash` / `use_entry_point` = False — shu dalillar false-positive bergan bo'lsa,
    ularsiz qayta yaratish uchun. Hech qanday dalil qolmasa, SHA256 bo'yicha aniq qoida yoziladi.
    """
    name = rule_name or default_rule_name(report)
    # Kuchli ($x) satr yolg'iz o'zi qoidani ishga tushiradi — shuning uchun qisqa/umumiy satr
    # ("notepad.pdb", "DLL1.dll") balli yuqori bo'lsa ham $s guruhiga tushiriladi.
    strong = [c for c in candidates if c.strong and not is_weak_standalone(c.value)][:MAX_STRONG]
    normal = [c for c in candidates if c not in strong and c.category != "api"][:MAX_NORMAL]
    if len(normal) == 1 and is_weak_standalone(normal[0].value):
        normal = []          # bitta kuchsiz satr yolg'iz shart bo'lib qolmasin

    lines_strings: list[str] = []
    for i, c in enumerate(strong, 1):
        lines_strings.append(f'$x{i} = "{yara_escape(c.value)}" {_modifiers(c)}')
    for i, c in enumerate(normal, 1):
        lines_strings.append(f'$s{i} = "{yara_escape(c.value)}" {_modifiers(c)}')

    # --- Shart (condition)
    parts: list[str] = []
    if strong:
        need = 2 if len(strong) >= 4 else 1
        parts.append("any of ($x*)" if need == 1 else f"{need} of ($x*)")
    if normal:
        need = max(1, min(len(normal), math.ceil(len(normal) * 0.6)))
        parts.append(f"{need} of ($s*)" if len(normal) > 1 else "$s1")
    use_pe = report.is_pe
    # imphash faqat importlari yetarlicha ko'p bo'lsa o'ziga xos (.NET va kichik fayllarda hammasi bir xil)
    if use_imphash and use_pe and report.pe.get("imphash") and report.pe.get("import_count", 0) >= 10:
        parts.append(f'pe.imphash() == "{report.pe["imphash"]}"')

    # Kirish nuqtasi kodi faqat BOSHQA DALIL BO'LMAGANDA (masalan, packlangan fayl) ishlatiladi:
    # kompilyator/packer stub'i minglab toza dasturlarda bir xil bo'lishi mumkin.
    if not parts and use_entry_point and use_pe and report.pe.get("entry_point_pattern"):
        tokens = report.pe["entry_point_pattern"].split()
        while tokens and tokens[-1] in ("CC", "90", "00", "??"):   # int3/nop to'ldiruvchilar
            tokens.pop()
        if sum(1 for b in tokens if b != "??") >= 12:
            lines_strings.append(f"$ep = {{ {' '.join(tokens)} }}")
            parts.append("$ep at pe.entry_point")

    header: list[str] = []
    if not parts:
        # Hech qanday dalil topilmadi — eng kamida hash bo'yicha aniq qoida
        header.append('import "hash"')
        parts.append(f'hash.sha256(0, filesize) == "{report.sha256}"')
    if use_pe:
        header.insert(0, 'import "pe"')

    base = []
    if report.file_type.magic_condition:
        base.append(report.file_type.magic_condition)
    base.append(f"filesize < {filesize_limit(report.size)}")
    evidence = parts[0] if len(parts) == 1 else "(\n        " + " or\n        ".join(parts) + "\n    )"
    condition = " and ".join(base) + " and " + evidence

    meta = build_meta(report, author, "AutoYARA (offline shablon)")
    out: list[str] = []
    if header:
        out += header + [""]
    out.append(f"rule {name}")
    out.append("{")
    out.append("    meta:")
    out += [f"        {m}" for m in meta]
    if lines_strings:
        out.append("    strings:")
        out += [f"        {s}" for s in lines_strings]
    out.append("    condition:")
    out.append(f"        {condition}")
    out.append("}")
    return "\n".join(out) + "\n"
