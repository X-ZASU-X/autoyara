"""Yaratilgan YARA qoidasini avtomatik tekshirish.

Bosqichlar:
  1. Kompilyatsiya       - YARA sintaksisi to'g'rimi?
  2. Namunaga moslik     - qoida namunaning o'zini topadimi?
  3. Grounding           — qoidadagi har bir satr namunada haqiqatan bormi?
                           (LLM "o'ylab topgan" satrlarni ushlaydi)
  4. False-positive      — toza fayllar papkasida xato signal bermaydimi?
  5. Lint (sifat)        - qisqa/umumiy satrlar, meta yo'qligi va h.k. (ogohlantirish)

Natija `ValidationResult.feedback()` orqali LLM'ga tuzatish uchun qaytariladi.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable

import yara

from autoyara.analysis.goodware import GoodwareDB, is_common_string, select_files
from autoyara.generation.yarautil import (
    StringDef,
    imported_modules,
    is_weak_standalone,
    module_references,
    parse_string_defs,
    rule_names,
    section_text,
)

SCAN_TIMEOUT = 20   # bitta fayl uchun soniya


WEAK_CHECK_MAX_STRINGS = 64   # bundan ko'p satrli qoidalarda kuchsiz shart tekshiruvi o'tkazilmaydi


def _is_weak_def(d: StringDef) -> bool:
    v = d.text_value()
    if v is not None:
        return is_weak_standalone(v)
    if d.kind == "hex":
        return len(re.findall(r"[0-9A-Fa-f]{2}", d.value)) < 8
    return False      # regex: uzunligini baholab bo'lmaydi


def _compile(source: str) -> yara.Rules:
    """Qoidani `include` direktivalarisiz kompilyatsiya qiladi (fayl tizimiga kirish yo'q)."""
    return yara.compile(source=source, includes=False)


COMMON_PE_FIELDS = (
    "pe.imphash()", "pe.number_of_sections", "pe.number_of_imports", "pe.number_of_exports",
    "pe.imports(\"dll\", \"func\")", "pe.exports(\"name\")", "pe.entry_point", "pe.timestamp",
    "pe.is_dll()", "pe.is_32bit()", "pe.is_64bit()", "pe.machine", "pe.subsystem",
    "pe.sections[i].name", "pe.pdb_path", "pe.version_info[\"CompanyName\"]",
)


@lru_cache(maxsize=512)
def _field_exists(module: str, name: str) -> bool:
    """YARA'ning o'zidan so'raymiz: `modul.nom` mavjudmi? Faqat "invalid field name" xatosi
    maydon yo'qligini bildiradi (funksiya/massiv uchun "wrong usage" — demak, mavjud).
    Modul bu YARA build'ida bo'lmasa — tekshirib bo'lmaydi, mavjud deb hisoblanadi."""
    try:
        yara.compile(source=f'import "{module}" rule t {{ condition: {module}.{name} }}')
    except yara.Error as exc:
        return "invalid field name" not in str(exc)
    return True


_SYNTAX_HINTS = (
    (r'wrong usage of identifier "(\w+)"',
     ' -> "{0}" is a function, an array or a dictionary and cannot be used on its own. Functions '
     'need parentheses (pe.is_dll(), pe.imphash(), pe.imports("kernel32.dll", "CreateFileA")); '
     'arrays need an index (pe.sections[0].name == ".text"); dictionaries need a key '
     '(pe.version_info["CompanyName"] == "..."). If unsure, remove this check.'),
    (r'"(\w+)" is not a function',
     ' -> "{0}" is not a function: remove the parentheses or use an index/key instead.'),
    (r'wrong arguments for function "(\w+)"',
     ' -> wrong arguments for "{0}". Examples: pe.imports("kernel32.dll", "CreateFileA"), '
     'pe.imports("kernel32.dll"), pe.exports("FunctionName").'),
    (r"unexpected <(?:true|false)>",
     " -> YARA cannot compare with true/false. Write `pe.is_dll()` or `not pe.is_dll()`."),
    (r'unreferenced string "(\$\w+)"',
     " -> every defined string must be used in the condition: use {0} or delete it."),
)


def _syntax_hint(message: str) -> str:
    """YARA'ning qisqa xato xabariga LLM uchun tushunarli izoh qo'shadi."""
    for pattern, hint in _SYNTAX_HINTS:
        m = re.search(pattern, message)
        if m:
            return hint.format(*m.groups())
    return ""


def unknown_module_fields(rule_text: str) -> list[str]:
    """Qoidadagi mavjud bo'lmagan modul maydonlari (masalan `pe.import_count`).

    YARA kompilyatori faqat BIRINCHI xatoni aytadi — model har urinishda bittadan tuzatib,
    urinishlar tugab qoladi. Bu tekshiruv hammasini bir yo'la topadi."""
    return [f"{m}.{f}" for m, f in module_references(rule_text) if not _field_exists(m, f)]


@dataclass
class ValidationResult:
    compiled: bool = False
    rule_names: list[str] = field(default_factory=list)
    matches_sample: bool = False
    matched_rules: list[str] = field(default_factory=list)
    string_count: int = 0
    ungrounded: list[str] = field(default_factory=list)      # namunada topilmagan satrlar
    weak_standalone: list[str] = field(default_factory=list)  # yolg'iz o'zi yetarli bo'lgan kuchsiz satrlar
    brittle: list[str] = field(default_factory=list)          # bittasi yo'qolsa qoida ishlamaydigan satrlar
    goodware_scanned: int = 0
    false_positives: list[dict] = field(default_factory=list)  # {"file":..., "rules":[...]}
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    require_grounded: bool = True

    @property
    def ok(self) -> bool:
        return (
            self.compiled
            and self.matches_sample
            and not self.false_positives
            and (not self.ungrounded or not self.require_grounded)
            and not self.errors
        )

    @property
    def quality(self) -> int:
        """0..100 — taxminiy sifat bahosi (UI va qoidalarni solishtirish uchun)."""
        if not self.compiled:
            return 0
        q = 30
        if self.matches_sample:
            q += 30
        if not self.ungrounded:
            q += 15
        if self.goodware_scanned and not self.false_positives:
            q += 15
        elif not self.goodware_scanned:
            q += 5
        q -= 10 * len(self.errors)
        q -= 3 * len(self.warnings)
        q += min(self.string_count, 5)
        return max(0, min(100, q))

    def feedback(self) -> str:
        """LLM'ga qaytariladigan tuzatish ko'rsatmasi (inglizcha — modellar uchun aniqroq)."""
        lines: list[str] = []
        for e in self.errors:
            lines.append(f"- ERROR: {e}")
        for w in self.warnings:
            lines.append(f"- WARNING: {w}")
        return "\n".join(lines) if lines else "No problems found."

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "quality": self.quality,
            "compiled": self.compiled,
            "rule_names": self.rule_names,
            "matches_sample": self.matches_sample,
            "matched_rules": self.matched_rules,
            "string_count": self.string_count,
            "ungrounded": self.ungrounded,
            "weak_standalone": self.weak_standalone,
            "brittle": self.brittle,
            "goodware_scanned": self.goodware_scanned,
            "false_positives": self.false_positives,
            "errors": self.errors,
            "warnings": self.warnings,
        }

    def summary_lines(self) -> list[str]:
        mark = lambda b: "[OK]" if b else "[--]"  # noqa: E731
        if not self.compiled:
            return ["[--] Kompilyatsiya (qolgan tekshiruvlar o'tkazilmadi)", "Sifat bahosi: 0/100"] + \
                   [f"  XATO: {e}" for e in self.errors]
        lines = [
            f"{mark(self.compiled)} Kompilyatsiya",
            f"{mark(self.matches_sample)} Namunani topadi",
            f"{mark(not self.ungrounded)} Barcha satrlar namunada bor"
            + (f" (topilmadi: {', '.join(self.ungrounded[:6])})" if self.ungrounded else ""),
            f"{mark(not self.weak_standalone)} Shart kuchli (bitta qisqa satr yetarli emas)"
            + (f" (kuchsiz: {', '.join(self.weak_standalone[:6])})" if self.weak_standalone else ""),
            f"{mark(not self.brittle)} Variantlarga chidamli (bitta satr yo'qolsa ham ishlaydi)"
            + (f" (majburiy: {', '.join(self.brittle[:6])})" if self.brittle else ""),
        ]
        if self.goodware_scanned:
            lines.append(f"{mark(not self.false_positives)} False-positive: {len(self.false_positives)} ta "
                         f"({self.goodware_scanned} ta toza fayl tekshirildi)")
        else:
            lines.append("- False-positive tekshiruvi o'tkazilmadi (toza fayllar papkasi berilmagan)")
        lines.append(f"Sifat bahosi: {self.quality}/100")
        lines += [f"  XATO: {e}" for e in self.errors]
        lines += [f"  ogohlantirish: {w}" for w in self.warnings]
        return lines


class RuleValidator:
    def __init__(
        self,
        goodware_dir: str | os.PathLike | None = None,
        goodware_db: GoodwareDB | None = None,
        max_goodware_files: int = 2000,
        max_goodware_file_mb: int = 32,
        require_grounded: bool = True,
        progress: Callable[[str], None] | None = None,
    ):
        self.goodware_dir = Path(goodware_dir).expanduser() if goodware_dir else None
        self.goodware_db = goodware_db or GoodwareDB.empty()
        self.max_goodware_files = max_goodware_files
        self.max_goodware_file_mb = max_goodware_file_mb
        self.require_grounded = require_grounded
        self.progress = progress
        self._goodware_cache: list[Path] | None = None

    # ------------------------------------------------------------------ asosiy
    def validate(self, rule_text: str, sample: bytes) -> ValidationResult:
        res = ValidationResult(require_grounded=self.require_grounded)
        if not rule_text or not rule_text.strip():
            res.errors.append("The response did not contain a YARA rule.")
            return res

        # 0. Mavjud bo'lmagan modul maydonlari (barchasi bir yo'la — YARA faqat birinchisini aytadi)
        unknown = unknown_module_fields(rule_text)
        if unknown:
            res.errors.append(
                f"These module fields DO NOT EXIST in YARA: {', '.join(unknown)}. Keys of the `pe` "
                "object in sample_data (import_count, entry_point_pattern, imported_dlls, packer ...) are "
                "analysis data, NOT YARA fields. Remove them or use real ones, e.g. "
                + ", ".join(COMMON_PE_FIELDS) + ".")
            missing_imports = {m for m, _f in module_references(rule_text)} - imported_modules(rule_text)
            if missing_imports:
                res.errors.append("Missing import statement(s): "
                                  + ", ".join(f'import "{m}"' for m in sorted(missing_imports)))
            return res

        # 1. Kompilyatsiya. `include` taqiqlanadi: LLM (namunadagi prompt injection orqali)
        # kompyuterdagi ixtiyoriy faylni qoidaga qo'shib o'qiy olmasligi kerak.
        try:
            rules = _compile(rule_text)
        except yara.SyntaxError as exc:
            res.errors.append(f"YARA syntax error: {exc}{_syntax_hint(str(exc))}")
            return res
        except yara.Error as exc:
            res.errors.append(f"YARA compile error: {exc}")
            return res
        res.compiled = True
        res.rule_names = rule_names(rule_text)
        defs = parse_string_defs(rule_text)
        res.string_count = len(defs)

        # 2. Namunaga moslik
        try:
            matches = rules.match(data=sample, timeout=SCAN_TIMEOUT)
        except yara.Error as exc:
            res.errors.append(f"Scanning the sample failed: {exc}")
            return res
        res.matched_rules = [m.rule for m in matches]
        res.matches_sample = bool(matches)
        if not matches:
            res.errors.append("The rule does NOT match the sample it was generated from. "
                              "Relax the condition or use strings that are actually present.")
        else:
            missed = [n for n in res.rule_names if n not in res.matched_rules]
            if missed:
                res.warnings.append(f"Rules not matching the sample: {', '.join(missed)}")

        # 3. Grounding — har bir satr alohida tekshiriladi
        res.ungrounded = self._ungrounded_strings(defs, sample)
        if res.ungrounded:
            msg = ("These strings do not occur in the sample (hallucinated or wrong encoding/escaping): "
                   + ", ".join(res.ungrounded) + ". Use only strings from the provided candidate list.")
            (res.errors if self.require_grounded else res.warnings).append(msg)

        # 4. Kuchsiz shart: bitta qisqa/umumiy satr yolg'iz o'zi qoidani ishga tushiradimi?
        weak = self._weak_standalone(rules, defs, sample)
        if weak:
            res.weak_standalone = weak
            res.errors.append(
                "WEAK CONDITION: each of these short or generic strings ALONE is enough for the rule to "
                f"match: {', '.join(weak)}. Such names also occur in unrelated files. Require several of "
                "them together (e.g. '3 of ($s*)') and keep only long, specific strings (URLs, full "
                "paths, unique messages, domains) as standalone $x evidence.")

        # 4b. Mo'rt shart: bitta satr yo'qolsa ham qoida ishlamay qoladimi? (ogohlantirish)
        brittle = res.brittle = self._brittle_strings(rules, defs, sample)
        if brittle:
            res.warnings.append(
                "BRITTLE CONDITION: the rule stops matching if ANY ONE of these strings is missing: "
                f"{', '.join(brittle)}. Variants of a family usually change some strings. Combine evidence "
                "with OR, e.g. `(any of ($x*) or 3 of ($s*))`, instead of requiring each string with AND.")

        # 5. False-positive
        if self.goodware_dir:
            self._scan_goodware(rules, res, sample)

        # 6. Lint
        self._lint(rule_text, defs, res)
        return res

    # ------------------------------------------------------------------ kuchsiz shart
    def _weak_standalone(self, rules: yara.Rules, defs: list[StringDef], sample: bytes) -> list[str]:
        """Namuna nusxasidan qoidaning barcha satrlari o'chiriladi, keyin har biri alohida
        qaytariladi. Qoida faqat bitta kuchsiz satr bilan ishga tushsa — u ro'yxatga tushadi.
        Shartning ko'rinishidan (or / any of / N of) qat'i nazar ishlaydi."""
        if not defs or len(defs) > WEAK_CHECK_MAX_STRINGS:
            return []
        try:
            matches = rules.match(data=sample, timeout=SCAN_TIMEOUT)
        except yara.Error:
            return []
        spans: dict[tuple[str, str], list[tuple[int, int]]] = {}
        for m in matches:
            for s in m.strings:
                for inst in s.instances:
                    spans.setdefault((m.rule, s.identifier), []).append((inst.offset, inst.matched_length))
        if not spans:
            return []
        scrubbed = bytearray(sample)
        for ranges in spans.values():
            for off, ln in ranges:
                scrubbed[off:off + ln] = bytes(ln)
        try:
            if rules.match(data=bytes(scrubbed), timeout=SCAN_TIMEOUT):
                return []      # shart satrlarsiz ham bajariladi (imphash, hash ...) — satrlar sababchi emas
        except yara.Error:
            return []
        by_key = {(d.rule, d.identifier): d for d in defs if d.identifier != "$"}
        weak: list[str] = []
        for key, ranges in spans.items():
            d = by_key.get(key)
            if d is None or not _is_weak_def(d):
                continue
            buf = bytearray(scrubbed)
            for off, ln in ranges:
                buf[off:off + ln] = sample[off:off + ln]
            try:
                hit = any(m.rule == key[0] for m in rules.match(data=bytes(buf), timeout=SCAN_TIMEOUT))
            except yara.Error:
                continue
            if hit:
                v = d.text_value()
                weak.append(f"{d.identifier} ({v[:40]})" if v is not None else d.identifier)
        return weak

    # ------------------------------------------------------------------ mo'rt shart
    def _brittle_strings(self, rules: yara.Rules, defs: list[StringDef], sample: bytes) -> list[str]:
        """Har bir satrni namunadan alohida o'chirib ko'radi: o'chirilganda qoida ishlamay
        qolsa — bu satr majburiy. 3+ satrli qoidada majburiy satr bo'lishi variantlarni
        o'tkazib yuborish xavfini bildiradi (bitta qoidali matnlar uchun)."""
        owners = {d.rule for d in defs}
        if len(defs) < 3 or len(defs) > WEAK_CHECK_MAX_STRINGS or len(owners) != 1:
            return []
        try:
            matches = rules.match(data=sample, timeout=SCAN_TIMEOUT)
        except yara.Error:
            return []
        rule = owners.pop()
        spans: dict[str, list[tuple[int, int]]] = {}
        for m in matches:
            if m.rule != rule:
                continue
            for s in m.strings:
                for inst in s.instances:
                    spans.setdefault(s.identifier, []).append((inst.offset, inst.matched_length))
        if not spans:
            return []
        brittle: list[str] = []
        for ident, ranges in spans.items():
            buf = bytearray(sample)
            for off, ln in ranges:
                buf[off:off + ln] = bytes(ln)
            try:
                still = any(m.rule == rule for m in rules.match(data=bytes(buf), timeout=SCAN_TIMEOUT))
            except yara.Error:
                continue
            if not still:
                brittle.append(ident)
        return brittle

    # ------------------------------------------------------------------ grounding
    def _ungrounded_strings(self, defs: list[StringDef], sample: bytes) -> list[str]:
        """Har bir satr uchun alohida kichik qoida yasab, namunada bor-yo'qligini tekshiradi."""
        if not defs:
            return []
        parts: list[str] = []
        index: dict[str, str] = {}
        for i, d in enumerate(defs):
            rname = f"g{i}"
            index[rname] = f"{d.rule}:{d.identifier}" if d.identifier != "$" else f"{d.rule}:$<anon{i}>"
            mods = re.sub(r"\bprivate\b", "", d.modifiers).strip()
            parts.append(f"rule {rname} {{ strings: $a = {d.value} {mods} condition: $a }}")
        try:
            probe = _compile("\n".join(parts))
            found = {m.rule for m in probe.match(data=sample, timeout=SCAN_TIMEOUT)}
        except yara.Error:
            # Ba'zi murakkab satrlarni birga kompilyatsiya/skan qilib bo'lmasa — birma-bir
            return self._ungrounded_one_by_one(defs, sample)
        return [label for rname, label in index.items() if rname not in found]

    def _ungrounded_one_by_one(self, defs: list[StringDef], sample: bytes) -> list[str]:
        missing = []
        for i, d in enumerate(defs):
            label = f"{d.rule}:{d.identifier}" if d.identifier != "$" else f"{d.rule}:$<anon{i}>"
            mods = re.sub(r"\bprivate\b", "", d.modifiers).strip()
            try:
                r = _compile(f"rule g {{ strings: $a = {d.value} {mods} condition: $a }}")
                if not r.match(data=sample, timeout=SCAN_TIMEOUT):
                    missing.append(label)
            except yara.Error:
                continue
        return missing

    # ------------------------------------------------------------------ false positive
    def _goodware_files(self) -> list[Path]:
        """Toza fayllar ro'yxati (faqat yo'llar keshlanadi — fayllar skan paytida birma-bir
        o'qiladi, shuning uchun minglab fayllar xotirani to'ldirmaydi)."""
        if self._goodware_cache is None:
            self._goodware_cache, total = select_files(
                self.goodware_dir, self.max_goodware_files, self.max_goodware_file_mb)
            if self.progress:
                extra = (f" ({total} tadan butun papka bo'ylab tanlangan)"
                         if total > len(self._goodware_cache) else "")
                self.progress(f"False-positive tekshiruvi: {len(self._goodware_cache)} ta toza fayl{extra}")
        return self._goodware_cache

    def _scan_goodware(self, rules: yara.Rules, res: ValidationResult, sample: bytes) -> None:
        if not self.goodware_dir.exists():
            res.warnings.append(f"Goodware directory not found: {self.goodware_dir}")
            return
        for p in self._goodware_files():
            try:
                data = p.read_bytes()
            except OSError:
                continue
            if data == sample:
                # Namunaning o'zi (yoki aynan nusxasi) toza fayllar papkasida — FP emas
                continue
            path = str(p)
            res.goodware_scanned += 1
            try:
                hits = rules.match(data=data, timeout=SCAN_TIMEOUT)
            except yara.Error:
                continue
            if hits:
                res.false_positives.append({"file": path, "rules": [h.rule for h in hits],
                                            "strings": sorted({s.identifier for h in hits for s in h.strings})})
        if res.false_positives:
            fp_strings = sorted({s for fp in res.false_positives for s in fp["strings"]})
            sample_files = ", ".join(Path(fp["file"]).name for fp in res.false_positives[:5])
            res.errors.append(
                f"FALSE POSITIVE: the rule matches {len(res.false_positives)} clean file(s) "
                f"({sample_files}). Strings involved: {', '.join(fp_strings) or 'condition only'}. "
                "Remove these generic strings or require more strings in the condition."
            )

    # ------------------------------------------------------------------ lint
    def _lint(self, rule_text: str, defs: list[StringDef], res: ValidationResult) -> None:
        meta = section_text(rule_text, "meta")
        if meta is None:
            res.warnings.append("Rule has no meta section (description, author, date, hash).")
        elif not re.search(r"\bhash\w*\s*=", meta):
            res.warnings.append("meta section should contain the sample's sha256 hash.")
        if not defs and "pe.imphash" not in rule_text and "hash." not in rule_text:
            res.warnings.append("Rule has no strings; it relies only on the condition.")
        common, short, weak_x = [], [], []
        for d in defs:
            v = d.text_value()
            if d.identifier.startswith("$x") and _is_weak_def(d):
                weak_x.append(f"{d.identifier} ({v[:40]})" if v is not None else d.identifier)
            if v is None:
                if d.kind == "hex":
                    concrete = len(re.findall(r"[0-9A-Fa-f]{2}", d.value))
                    if concrete < 4:
                        short.append(d.identifier)
                continue
            if len(v) < 4:
                short.append(d.identifier)
            elif v in self.goodware_db or is_common_string(v):
                common.append(f"{d.identifier} ({v[:40]})")
        if weak_x:
            res.warnings.append(
                f"Named as strong $x evidence but short or a generic Windows API name: {', '.join(weak_x)}. "
                "Rename them to $s (supporting strings) and require several together.")
        if short:
            res.warnings.append(f"Very short strings (likely to cause false positives): {', '.join(short)}")
        if common:
            res.warnings.append(f"Strings that also occur in clean software: {', '.join(common)}")
        cond = section_text(rule_text, "condition") or ""
        if "filesize" not in cond and not re.search(r"uint(?:16|32)(?:be)?\(0\)", cond):
            res.warnings.append("Condition does not check file type (e.g. uint16(0) == 0x5A4D) or filesize.")
        if re.search(r"\ball of them\b", cond) and len(defs) > 12:
            res.warnings.append("'all of them' with many strings is brittle; prefer 'N of ($s*)'.")
