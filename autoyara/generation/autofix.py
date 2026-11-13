"""LLM yozgan qoidadagi MEXANIK xatolarni avtomatik tuzatish.

Kichik (lokal) modellar ma'nosi to'g'ri, lekin sintaksisi noto'g'ri qoidalar yozadi va
YARA'ning qisqa xato xabaridan ("wrong usage of identifier") nimani tuzatishni
tushunmay, bir xil xatoni takrorlaydi. Quyidagilar ma'noni o'zgartirmaydi, shuning
uchun modelga urinish sarflatmasdan o'zimiz tuzatamiz:

  * yetishmagan `import "pe"` (va boshqa modullar);
  * argumentsiz funksiyani qavssiz yozish: `pe.is_dll`  ->  `pe.is_dll()`;
  * mantiqiy funksiyani true/false bilan solishtirish (YARA'da sintaksis xatosi):
    `pe.is_dll() == false` -> `not pe.is_dll()`,  `pe.is_dll() == true` -> `pe.is_dll()`.

Qolgan barcha xatolar validator orqali modelga qaytariladi.
"""

from __future__ import annotations

import re
from functools import lru_cache

import yara

from autoyara.generation.yarautil import YARA_MODULES, add_missing_imports, module_references

_LITERAL = r'"(?:\\.|[^"\\])*"'


@lru_cache(maxsize=512)
def is_zero_arg_function(module: str, name: str) -> bool:
    """`modul.nom()` argumentsiz chaqiriladigan funksiyami (pe.is_dll, pe.imphash ...)?"""
    try:
        yara.compile(source=f'import "{module}" rule t {{ condition: {module}.{name}() }}')
    except yara.Error:
        return False
    return True


def _sub_outside_literals(pattern: str, repl, text: str) -> str:
    """Qo'shtirnoqdagi matnlarga (meta qiymatlari, satrlar) tegmasdan almashtiradi."""
    rx = re.compile(f"({_LITERAL})|{pattern}")

    def _cb(m: re.Match) -> str:
        return m.group(0) if m.group(1) is not None else repl(m)
    return rx.sub(_cb, text)


def autofix_rule(rule_text: str) -> tuple[str, list[str]]:
    """Qaytaradi: (tuzatilgan matn, nima tuzatilgani haqida qisqa izohlar)."""
    notes: list[str] = []
    if not rule_text.strip():
        return rule_text, notes

    text, added = add_missing_imports(rule_text)
    if added:
        notes.append("import qo'shildi: " + ", ".join(added))

    funcs = sorted({f"{m}.{f}" for m, f in module_references(text) if is_zero_arg_function(m, f)})
    if funcs:
        names = "|".join(re.escape(f) for f in funcs)
        before = text
        text = _sub_outside_literals(rf"(?<![\w$.])({names})\b(?!\s*\()", lambda m: m.group(2) + "()", text)
        if text != before:
            notes.append("qavslar qo'shildi: " + ", ".join(f + "()" for f in funcs))

    mods = "|".join(YARA_MODULES)
    call = rf"(?<![\w$.])((?:{mods})\.\w+\(\))"
    before = text
    text = _sub_outside_literals(rf"{call}\s*==\s*false\b", lambda m: f"not {m.group(2)}", text)
    text = _sub_outside_literals(rf"{call}\s*==\s*true\b", lambda m: m.group(2), text)
    text = _sub_outside_literals(rf"\bfalse\s*==\s*{call}", lambda m: f"not {m.group(2)}", text)
    text = _sub_outside_literals(rf"\btrue\s*==\s*{call}", lambda m: m.group(2), text)
    if text != before:
        notes.append("'== true/false' solishtiruvi tuzatildi")
    return text, notes
