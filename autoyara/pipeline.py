"""AutoYARA asosiy oqimi (pipeline).

    namuna ─► statik tahlil ─► (Cuckoo) ─► nomzod satrlar ─► LLM ─► validatsiya
                                                              ▲          │
                                                              └─ tuzatish ┘ (max_attempts marta)
    ─► eng yaxshi qoida ─► saqlash ─► (Cuckoo'ga deploy)
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from autoyara.analysis.goodware import GoodwareDB
from autoyara.analysis.static import AnalysisReport, StaticAnalyzer
from autoyara.config import Config
from autoyara.generation.candidates import Candidate, excluded_ranges, select_candidates
from autoyara.generation.template import build_template_rule, default_rule_name
from autoyara.generation.autofix import autofix_rule
from autoyara.generation.yarautil import extract_rule_text, parse_string_defs
from autoyara.llm.client import LLMClient, LLMError, Message, make_client
from autoyara.llm.prompts import SYSTEM_PROMPT, build_generation_prompt, build_repair_prompt
from autoyara.sandbox.cuckoo import CuckooClient, DynamicReport, SandboxError, deploy_rule, load_report_file
from autoyara.validation.validator import RuleValidator, ValidationResult

Progress = Callable[[str], None]
TEMPLATE_PRUNE_ROUNDS = 8   # shablon qoidasidan FP beruvchi dalillarni olib tashlash urinishlari


@dataclass
class Attempt:
    number: int
    source: str                 # "llm:<model>" | "template"
    rule: str
    validation: ValidationResult
    explanation: str = ""       # LLM'ning izohi (qoidadan oldingi matn)
    error: str = ""             # LLM so'rovi xatosi
    seconds: float = 0.0

    def to_dict(self) -> dict:
        return {
            "number": self.number, "source": self.source, "rule": self.rule,
            "explanation": self.explanation, "error": self.error, "seconds": round(self.seconds, 2),
            "validation": self.validation.to_dict(),
        }


@dataclass
class GenerationResult:
    report: AnalysisReport
    candidates: list[Candidate]
    dynamic: DynamicReport | None
    attempts: list[Attempt] = field(default_factory=list)
    best: Attempt | None = None
    output_dir: Path | None = None
    rule_path: Path | None = None
    deployed_to: Path | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def rule(self) -> str:
        return self.best.rule if self.best else ""

    @property
    def ok(self) -> bool:
        return bool(self.best and self.best.validation.ok)

    def to_dict(self) -> dict:
        return {
            "sample": {"name": self.report.name, "sha256": self.report.sha256, "size": self.report.size},
            "ok": self.ok,
            "best_attempt": self.best.number if self.best else None,
            "rule_path": str(self.rule_path) if self.rule_path else None,
            "deployed_to": str(self.deployed_to) if self.deployed_to else None,
            "notes": self.notes,
            "candidates": [c.to_dict() for c in self.candidates],
            "attempts": [a.to_dict() for a in self.attempts],
        }


def _split_explanation(response: str) -> str:
    idx = response.find("```")
    return response[:idx].strip() if idx > 0 else ""


class AutoYara:
    def __init__(self, config: Config | None = None, progress: Progress | None = None,
                 llm_client: LLMClient | None = None):
        self.config = config or Config()
        self.progress: Progress = progress or (lambda _m: None)
        self._llm_client = llm_client          # testlar uchun tashqaridan berish mumkin
        self._goodware: GoodwareDB | None = None

    # ------------------------------------------------------------------ qismlar
    @property
    def goodware(self) -> GoodwareDB:
        if self._goodware is None:
            path = self.config.analysis.goodware_db
            if path and Path(path).expanduser().is_file():
                self._goodware = GoodwareDB.load(path)
                self.progress(f"Goodware bazasi yuklandi: {len(self._goodware)} ta satr")
            else:
                self._goodware = GoodwareDB.empty()
        return self._goodware

    def make_validator(self) -> RuleValidator:
        v = self.config.validation
        return RuleValidator(
            goodware_dir=v.goodware_dir or None,
            goodware_db=self.goodware,
            max_goodware_files=v.max_goodware_files,
            max_goodware_file_mb=v.max_goodware_file_mb,
            require_grounded=v.require_grounded_strings,
            progress=self.progress,
        )

    def analyze(self, sample: str | os.PathLike) -> AnalysisReport:
        self.progress("Statik tahlil...")
        return StaticAnalyzer(self.config.analysis).analyze(sample)

    def candidates_for(self, report: AnalysisReport) -> list[Candidate]:
        return select_candidates(
            report.strings, self.goodware,
            limit=self.config.analysis.max_candidate_strings,
            exclude=excluded_ranges(report.pe),
            data=report.data,
            pe_info=report.pe,
        )

    def dynamic_analysis(self, sample: str | os.PathLike) -> DynamicReport:
        self.progress(f"Namuna sandbox'ga yuborilmoqda ({self.config.cuckoo.flavor}: {self.config.cuckoo.url})...")
        return CuckooClient(self.config.cuckoo, progress=self.progress).analyze(sample)

    def build_prompt(self, report: AnalysisReport, candidates: list[Candidate],
                     dynamic: DynamicReport | None = None) -> str:
        return build_generation_prompt(
            report, candidates, default_rule_name(report), author=self.config.output.author,
            dynamic=dynamic.to_prompt_dict() if dynamic else None, date=_dt.date.today().isoformat(),
        )

    # ------------------------------------------------------------------ asosiy oqim
    def run(
        self,
        sample: str | os.PathLike,
        use_sandbox: bool = False,
        sandbox_report: str | os.PathLike | None = None,
        deploy: bool = False,
        save: bool = True,
    ) -> GenerationResult:
        report = self.analyze(sample)
        for w in report.warnings:
            self.progress(f"Ogohlantirish: {w}")

        dynamic: DynamicReport | None = None
        notes: list[str] = []
        if sandbox_report:
            dynamic = load_report_file(sandbox_report)
            self.progress(f"Sandbox hisoboti fayldan o'qildi: {sandbox_report}")
        elif use_sandbox:
            try:
                dynamic = self.dynamic_analysis(sample)
            except SandboxError as exc:
                notes.append(f"Sandbox tahlili o'tkazilmadi: {exc}")
                self.progress(f"Sandbox xatosi (statik tahlil bilan davom etiladi): {exc}")

        candidates = self.candidates_for(report)
        self.progress(f"Nomzod satrlar: {len(candidates)} ta")
        result = GenerationResult(report=report, candidates=candidates, dynamic=dynamic, notes=notes)
        validator = self.make_validator()

        client = self._llm_client
        if client is None:
            try:
                client = make_client(self.config.llm)
            except LLMError as exc:
                notes.append(str(exc))
                self.progress(f"LLM sozlanmagan: {exc} - offline shablon ishlatiladi")
                client = None

        if client is not None:
            self._llm_loop(client, report, candidates, dynamic, validator, result)

        if not any(a.validation.ok for a in result.attempts):
            if client is not None:
                self.progress("LLM yaroqli qoida bermadi - offline shablon sinab ko'rilmoqda")
            self._template_attempt(report, candidates, validator, result)

        result.best = self._pick_best(result.attempts)
        if result.best:
            self.progress(f"Tanlangan qoida: urinish #{result.best.number} ({result.best.source}), "
                          f"sifat {result.best.validation.quality}/100")
        if save:
            self._save(result)
        if deploy:
            self._deploy(result)
        return result

    def _llm_loop(self, client: LLMClient, report: AnalysisReport, candidates: list[Candidate],
                  dynamic: DynamicReport | None, validator: RuleValidator, result: GenerationResult) -> None:
        messages = [Message("user", self.build_prompt(report, candidates, dynamic))]
        attempts = max(1, self.config.llm.max_attempts)
        improved = False
        for n in range(1, attempts + 1):
            self.progress(f"LLM ({client.name}) - urinish {n}/{attempts}...")
            t0 = time.monotonic()
            try:
                response = client.chat(SYSTEM_PROMPT, messages)
            except LLMError as exc:
                result.notes.append(f"LLM xatosi: {exc}")
                self.progress(f"LLM xatosi: {exc}")
                break
            rule, fixes = autofix_rule(extract_rule_text(response))
            if fixes:
                self.progress(f"  -> avtomatik tuzatildi: {'; '.join(fixes)}")
            validation = validator.validate(rule, report.data)
            attempt = Attempt(n, f"llm:{client.name}", rule, validation,
                              explanation=_split_explanation(response), seconds=time.monotonic() - t0)
            result.attempts.append(attempt)
            self.progress(f"  -> {'YAROQLI' if validation.ok else 'xatolar bor'} "
                          f"(sifat {validation.quality}/100, xatolar: {len(validation.errors)})")
            if validation.ok:
                # Yaroqli, lekin mo'rt (bitta satr yo'qolsa ishlamaydi) — bitta yaxshilash urinishi.
                # Yangisi yomonroq chiqsa, _pick_best baribir eng yaxshisini tanlaydi.
                if not validation.brittle or improved or n == attempts:
                    return
                improved = True
                self.progress("  -> qoida yaroqli, lekin shart mo'rt - bitta yaxshilash urinishi")
            messages.append(Message("assistant", response))
            messages.append(Message("user", build_repair_prompt(validation.feedback())))

    def _template_attempt(self, report: AnalysisReport, candidates: list[Candidate],
                          validator: RuleValidator, result: GenerationResult) -> None:
        self.progress("Offline shablon qoidasi yaratilmoqda...")
        author = self.config.output.author
        cands = list(candidates)
        use_imphash = use_ep = True
        rule = build_template_rule(report, cands, author=author)
        validation = validator.validate(rule, report.data)
        # False-positive bo'lsa: aybdor satrlarni (yoki imphash/EP shartini) olib tashlab qayta
        # urinish. Oxir-oqibat SHA256 bo'yicha aniq qoida qoladi — u toza fayllarda ishlamaydi.
        for _ in range(TEMPLATE_PRUNE_ROUNDS):
            if not validation.false_positives:
                break
            values = {d.identifier: d.text_value() for d in parse_string_defs(rule)}
            blamed = {s for fp in validation.false_positives for s in fp.get("strings", [])}
            bad_values = {values[i] for i in blamed if values.get(i)}
            before = (len(cands), use_imphash, use_ep)
            cands = [c for c in cands if c.value not in bad_values]
            if "$ep" in blamed:
                use_ep = False
            if before == (len(cands), use_imphash, use_ep):
                # Satrlarsiz (faqat shart bo'yicha) FP: avval imphash, keyin EP, keyin barcha satrlar
                if use_imphash:
                    use_imphash = False
                elif use_ep:
                    use_ep = False
                else:
                    cands = []
            self.progress(f"  -> false-positive: {len(validation.false_positives)} ta, "
                          "umumiy dalillarsiz qayta yaratilmoqda")
            new_rule = build_template_rule(report, cands, author=author,
                                           use_imphash=use_imphash, use_entry_point=use_ep)
            if new_rule == rule:
                break
            rule, validation = new_rule, validator.validate(new_rule, report.data)
        result.attempts.append(Attempt(len(result.attempts) + 1, "template", rule, validation))
        self.progress(f"  -> shablon: {'YAROQLI' if validation.ok else 'xatolar bor'} "
                      f"(sifat {validation.quality}/100)")

    @staticmethod
    def _pick_best(attempts: list[Attempt]) -> Attempt | None:
        if not attempts:
            return None
        # 1) yaroqlilar ichida LLM qoidasi afzal, 2) keyin sifat bahosi
        return max(attempts, key=lambda a: (a.validation.ok, a.source != "template",
                                            a.validation.quality, a.number))

    # ------------------------------------------------------------------ saqlash
    def _save(self, result: GenerationResult) -> None:
        r = result.report
        out = Path(self.config.output.dir).expanduser() / r.sha256[:16]
        out.mkdir(parents=True, exist_ok=True)
        result.output_dir = out
        if result.best and result.best.rule:
            name = default_rule_name(r)
            result.rule_path = out / f"{name}.yar"
            result.rule_path.write_text(result.best.rule, encoding="utf-8")
        (out / "analysis.json").write_text(
            json.dumps(r.to_dict(include_strings=500), ensure_ascii=False, indent=1), encoding="utf-8")
        if result.dynamic:
            (out / "sandbox.json").write_text(
                json.dumps(result.dynamic.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
        (out / "generation.json").write_text(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
        self.progress(f"Natijalar saqlandi: {out}")

    def _deploy(self, result: GenerationResult) -> None:
        if not result.rule_path:
            result.notes.append("Deploy qilinmadi: qoida saqlanmagan")
            return
        if not result.ok:
            result.notes.append("Deploy qilinmadi: qoida validatsiyadan o'tmagan")
            self.progress("Qoida validatsiyadan o'tmagani uchun sandbox'ga joylanmadi")
            return
        try:
            result.deployed_to = deploy_rule(result.rule_path, self.config.cuckoo)
            self.progress(f"Qoida sandbox'ga joylandi: {result.deployed_to} "
                          "(kuchga kirishi uchun Cuckoo/CAPE'ni qayta ishga tushiring)")
        except (SandboxError, OSError) as exc:
            result.notes.append(f"Deploy xatosi: {exc}")
            self.progress(f"Deploy xatosi: {exc}")
