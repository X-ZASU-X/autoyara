"""Statik tahlil orkestratori: fayl hech qachon ishga tushirilmaydi, faqat o'qiladi."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autoyara.analysis.filetype import FileType, detect_file_type, shannon_entropy
from autoyara.analysis.strings import ExtractedString, extract_strings, group_iocs
from autoyara.config import AnalysisConfig


@dataclass
class AnalysisReport:
    path: str
    name: str
    size: int
    md5: str
    sha1: str
    sha256: str
    file_type: FileType
    entropy: float
    strings: list[ExtractedString] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)
    pe: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)
    data: bytes = field(default=b"", repr=False)   # xotiradagi nusxa (validatsiya uchun)

    @property
    def is_pe(self) -> bool:
        return self.pe is not None

    def to_dict(self, include_strings: int | None = 300) -> dict[str, Any]:
        strings = self.strings if include_strings is None else self.strings[:include_strings]
        return {
            "path": self.path,
            "name": self.name,
            "size": self.size,
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "file_type": {
                "kind": self.file_type.kind,
                "description": self.file_type.description,
                "magic_condition": self.file_type.magic_condition,
            },
            "entropy": self.entropy,
            "string_count": len(self.strings),
            "strings": [s.to_dict() for s in strings],
            "iocs": self.iocs,
            "pe": self.pe,
            "warnings": self.warnings,
        }

    def summary_lines(self) -> list[str]:
        lines = [
            f"Fayl:      {self.name} ({self.size} bayt)",
            f"Tur:       {self.file_type.description}",
            f"SHA256:    {self.sha256}",
            f"MD5:       {self.md5}",
            f"Entropiya: {self.entropy:.3f}",
            f"Satrlar:   {len(self.strings)} ta",
        ]
        if self.pe:
            p = self.pe
            lines += [
                f"PE:        {p['machine']}, {'DLL' if p['is_dll'] else 'EXE'}, {p['subsystem']}, "
                f"kompilyatsiya: {p['compile_time'] or '?'}",
                f"Imphash:   {p['imphash'] or '-'}",
                "Bo'limlar: " + ", ".join(f"{s['name']}({s['entropy']})" for s in p["sections"]),
                f"Importlar: {p['import_count']} ta funksiya, {len(p['imports'])} ta DLL",
            ]
            if p["suspicious_imports"]:
                lines.append("Shubhali API: " + "; ".join(
                    f"{g}: {', '.join(v[:4])}" for g, v in p["suspicious_imports"].items()))
            if p["pdb_path"]:
                lines.append(f"PDB:       {p['pdb_path']}")
            if p["packer"]:
                lines.append(f"Packer:    {', '.join(p['packer'])}")
            for a in p["anomalies"][:8]:
                lines.append(f"  ! {a}")
        for cat, vals in self.iocs.items():
            if cat == "api":
                continue
            lines.append(f"IOC [{cat}]: " + ", ".join(vals[:5]) + (" ..." if len(vals) > 5 else ""))
        return lines


class StaticAnalyzer:
    def __init__(self, config: AnalysisConfig | None = None):
        self.config = config or AnalysisConfig()

    def analyze(self, path: str | os.PathLike) -> AnalysisReport:
        p = Path(path)
        if p.is_dir():
            raise ValueError(f"Bu papka, fayl emas: {p} (bitta namuna faylini ko'rsating)")
        if not p.is_file():
            raise FileNotFoundError(f"Fayl topilmadi: {p}")
        size = p.stat().st_size
        limit = self.config.max_file_size_mb * 1024 * 1024
        if size > limit:
            raise ValueError(f"Fayl juda katta ({size} bayt > {self.config.max_file_size_mb} MB)")
        return self.analyze_bytes(p.read_bytes(), name=p.name, path=str(p))

    def analyze_bytes(self, data: bytes, name: str = "sample", path: str = "") -> AnalysisReport:
        if not data:
            raise ValueError(f"Fayl bo'sh (0 bayt): {path or name}")
        ftype = detect_file_type(data)
        strings = extract_strings(data, min_len=self.config.min_string_length)
        report = AnalysisReport(
            path=path,
            name=name,
            size=len(data),
            md5=hashlib.md5(data).hexdigest(),
            sha1=hashlib.sha1(data).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest(),
            file_type=ftype,
            entropy=round(shannon_entropy(data), 3),
            strings=strings,
            iocs=group_iocs(strings),
            data=data,
        )
        if ftype.kind == "pe":
            try:
                from autoyara.analysis.pe import analyze_pe

                report.pe = analyze_pe(data)
                if report.pe.get("pdb_path"):
                    report.iocs.setdefault("pdb", [])
                    if report.pe["pdb_path"] not in report.iocs["pdb"]:
                        report.iocs["pdb"].insert(0, report.pe["pdb_path"])
            except Exception as exc:  # noqa: BLE001 — buzilgan PE: satrlar bilan davom etamiz
                report.warnings.append(f"PE tahlilida xato: {exc}")
        if report.entropy > 7.5:
            report.warnings.append("Butun fayl entropiyasi juda yuqori - namuna packlangan/shifrlangan "
                                   "bo'lishi mumkin; statik satrlar kam bo'ladi, Cuckoo tahlili tavsiya etiladi")
        return report
