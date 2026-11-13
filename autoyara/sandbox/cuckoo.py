"""Cuckoo Sandbox (2.x) va CAPEv2 bilan integratsiya.

Imkoniyatlar:
  * namunani sandbox'ga yuborish va tahlil tugashini kutish (REST API);
  * JSON hisobotdan YARA uchun foydali dinamik artefaktlarni ajratish
    (signaturalar, mutexlar, tarmoq, registr, fayllar, buyruqlar);
  * tayyor hisobot faylini (report.json) o'qish - sandbox serverisiz ham ishlaydi;
  * yaratilgan YARA qoidasini sandbox'ning qoidalar papkasiga joylash (deploy).

Eslatma: namuna faqat SIZ ko'rsatgan sandbox serveriga yuboriladi; bu kompyuterda
u hech qachon ishga tushirilmaydi.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests

from autoyara.config import CuckooConfig

FINISHED_OK = {"reported"}
FINISHED_BAD = {"failed_analysis", "failed_processing", "failed_reporting", "failed"}
MAX_ITEMS = 40   # har bir ro'yxatdan nechta element saqlanadi


class SandboxError(RuntimeError):
    pass


@dataclass
class DynamicReport:
    source: str = ""                      # "cuckoo" | "cape" | fayl yo'li
    task_id: int | None = None
    score: float | None = None
    family: list[str] = field(default_factory=list)
    signatures: list[dict] = field(default_factory=list)   # {name, description, severity}
    processes: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    mutexes: list[str] = field(default_factory=list)
    files_written: list[str] = field(default_factory=list)
    files_deleted: list[str] = field(default_factory=list)
    registry_written: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    http: list[str] = field(default_factory=list)
    user_agents: list[str] = field(default_factory=list)
    dropped: list[dict] = field(default_factory=list)      # {name, sha256, type}

    def to_dict(self) -> dict:
        return asdict(self)

    def to_prompt_dict(self) -> dict:
        """LLM'ga beriladigan qisqa ko'rinish (bo'sh maydonlarsiz)."""
        d = {k: v for k, v in self.to_dict().items() if v not in (None, [], "")}
        d.pop("source", None)
        d.pop("task_id", None)
        if "signatures" in d:
            d["signatures"] = [f"{s['name']} (severity {s.get('severity', '?')}): {s.get('description', '')}"
                               for s in self.signatures[:25]]
        return d

    def summary_lines(self) -> list[str]:
        lines = [f"Sandbox: {self.source}" + (f", task #{self.task_id}" if self.task_id else "")
                 + (f", ball: {self.score}" if self.score is not None else "")]
        if self.family:
            lines.append(f"Oila (family): {', '.join(self.family)}")
        for label, items in (
            ("Signaturalar", [s["name"] for s in self.signatures]),
            ("Mutexlar", self.mutexes), ("Domenlar", self.domains), ("IP manzillar", self.hosts),
            ("HTTP", self.http), ("Buyruqlar", self.commands), ("Registr (yozilgan)", self.registry_written),
            ("Yozilgan fayllar", self.files_written), ("Tashlangan fayllar", [d["name"] for d in self.dropped]),
        ):
            if items:
                lines.append(f"{label}: " + ", ".join(items[:6]) + (" ..." if len(items) > 6 else ""))
        return lines


# --------------------------------------------------------------------------- hisobotni o'qish
def _uniq(items, limit: int = MAX_ITEMS) -> list[str]:
    out: list[str] = []
    for it in items or []:
        if it is None:
            continue
        s = str(it).strip()
        if s and s not in out:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def _first(d: dict, *keys: str, default=None):
    for k in keys:
        if isinstance(d, dict) and d.get(k):
            return d[k]
    return default


# Sandbox'ning o'z xizmat IP'lari va Windows'ning standart shovqini
_NOISE_HOSTS = {"8.8.8.8", "8.8.4.4", "127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.252", "239.255.255.250"}
_NOISE_DOMAINS = ("microsoft.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com",
                  "digicert.com", "verisign.com", "bing.com", "live.com", "windows.com", "akamaitechnologies.com")


def _is_noise_domain(domain: str) -> bool:
    """microsoft.com va uning subdomenlari — ha; "notmicrosoft.com" — yo'q."""
    d = domain.lower().rstrip(".")
    return any(d == n or d.endswith("." + n) for n in _NOISE_DOMAINS)


def parse_report(data: dict, source: str = "") -> DynamicReport:
    """Cuckoo 2.x yoki CAPEv2 JSON hisobotini `DynamicReport` ga aylantiradi."""
    if not isinstance(data, dict):
        raise SandboxError("Hisobot JSON obyekt emas")
    # CAPE apiv2 ba'zan {"error": false, "data": {...}} ko'rinishida qaytaradi
    if "data" in data and isinstance(data["data"], dict) and "info" in data["data"]:
        data = data["data"]
    info = data.get("info", {}) or {}
    flavor = "cape" if ("malscore" in data or "CAPE" in data or "detections" in data) else "cuckoo"
    rep = DynamicReport(source=source or flavor, task_id=info.get("id"))
    rep.score = data.get("malscore", info.get("score"))

    det = data.get("detections")
    if isinstance(det, str) and det:
        rep.family = [det]
    elif isinstance(det, list):
        rep.family = _uniq(d.get("family") if isinstance(d, dict) else d for d in det)
    if not rep.family and isinstance(data.get("malfamily"), str) and data["malfamily"]:
        rep.family = [data["malfamily"]]

    for s in data.get("signatures", []) or []:
        if isinstance(s, dict) and s.get("name"):
            rep.signatures.append({
                "name": s["name"],
                "description": str(s.get("description", ""))[:200],
                "severity": s.get("severity"),
            })
    rep.signatures = rep.signatures[:MAX_ITEMS]

    behavior = data.get("behavior", {}) or {}
    summary = behavior.get("summary", {}) or {}
    rep.mutexes = _uniq(_first(summary, "mutex", "mutexes", default=[]))
    rep.files_written = _uniq(_first(summary, "file_written", "write_files", "file_created", default=[]))
    rep.files_deleted = _uniq(_first(summary, "file_deleted", "delete_files", default=[]))
    rep.registry_written = _uniq(_first(summary, "regkey_written", "write_keys", default=[]))
    rep.commands = _uniq(_first(summary, "command_line", "executed_commands", default=[]))

    procs = behavior.get("processes", []) or []
    rep.processes = _uniq(p.get("process_name") for p in procs if isinstance(p, dict))
    if not rep.commands:
        rep.commands = _uniq(_first(p.get("environ", {}) or {}, "CommandLine") or p.get("command_line")
                             for p in procs if isinstance(p, dict))

    net = data.get("network", {}) or {}
    rep.domains = _uniq(
        dom for dom in ((d.get("domain") if isinstance(d, dict) else d) for d in net.get("domains", []) or [])
        if dom and not _is_noise_domain(str(dom))
    )
    rep.hosts = _uniq(
        h for h in ((x.get("ip") if isinstance(x, dict) else x) for x in net.get("hosts", []) or [])
        if h and h not in _NOISE_HOSTS
    )
    http = net.get("http", []) or net.get("http_ex", []) or []
    rep.http = _uniq(
        (h.get("uri") or f"http://{h.get('host', '')}{h.get('path', '')}") for h in http if isinstance(h, dict)
    )
    rep.user_agents = _uniq(h.get("user-agent") or h.get("user_agent") for h in http if isinstance(h, dict))

    for d in (data.get("dropped", []) or [])[:MAX_ITEMS]:
        if isinstance(d, dict):
            rep.dropped.append({"name": d.get("name") or Path(str(d.get("path", ""))).name,
                                "sha256": d.get("sha256", ""), "type": str(d.get("type", ""))[:80]})
    return rep


def load_report_file(path: str | os.PathLike) -> DynamicReport:
    p = Path(path).expanduser()
    with open(p, encoding="utf-8-sig") as fh:    # -sig: Windows'da BOM bilan saqlangan fayllar
        return parse_report(json.load(fh), source=f"hisobot fayli ({p.name})")


# --------------------------------------------------------------------------- REST API klienti
class CuckooClient:
    """Cuckoo 2.x REST API (`cuckoo api`) va CAPEv2 apiv2 uchun minimal klient."""

    def __init__(self, cfg: CuckooConfig, session: requests.Session | None = None,
                 progress: Callable[[str], None] | None = None):
        self.cfg = cfg
        self.base = cfg.url.rstrip("/")
        self.flavor = cfg.flavor.lower()
        if self.flavor not in ("cuckoo", "cape"):
            raise SandboxError(f"Noma'lum sandbox turi: {cfg.flavor} (cuckoo | cape)")
        self.session = session or requests.Session()
        self.session.verify = cfg.verify_ssl
        token = cfg.resolved_token()
        if token:
            scheme = "Token" if self.flavor == "cape" else "Bearer"
            self.session.headers["Authorization"] = f"{scheme} {token}"
        self.progress = progress or (lambda _m: None)

    # -- yordamchi
    def _url(self, cuckoo_path: str, cape_path: str) -> str:
        return self.base + (cape_path if self.flavor == "cape" else cuckoo_path)

    def _request(self, method: str, url: str, **kw) -> Any:
        try:
            resp = self.session.request(method, url, timeout=kw.pop("timeout", 60), **kw)
        except requests.RequestException as exc:
            raise SandboxError(f"Sandbox'ga ulanib bo'lmadi ({self.base}): {exc}") from exc
        if resp.status_code == 401:
            raise SandboxError("Sandbox API tokeni noto'g'ri yoki berilmagan (401)")
        hint = (f"{self.base} manzilida {'CAPEv2' if self.flavor == 'cape' else 'Cuckoo'} API ishlayaptimi? "
                "cuckoo.url va cuckoo.flavor (cuckoo | cape) sozlamalarini tekshiring.")
        if resp.status_code == 404:
            raise SandboxError(f"Sandbox API manzili topilmadi (404): {url}. {hint}")
        if resp.status_code >= 400:
            raise SandboxError(f"Sandbox API xatosi {resp.status_code}: {resp.text[:300]}")
        try:
            data = resp.json()
        except ValueError as exc:
            kind = "HTML sahifa" if "<html" in resp.text[:500].lower() else "JSON bo'lmagan javob"
            raise SandboxError(f"Sandbox {kind} qaytardi - bu Cuckoo/CAPE API emas. {hint}") from exc
        if self.flavor == "cape" and isinstance(data, dict) and data.get("error"):
            raise SandboxError(f"CAPE xatosi: {data.get('error_value') or data}")
        return data

    # -- API
    def submit(self, path: str | os.PathLike) -> int:
        p = Path(path)
        form = {"timeout": str(self.cfg.analysis_timeout)}
        for key in ("machine", "package", "options"):
            if getattr(self.cfg, key):
                form[key] = getattr(self.cfg, key)
        with open(p, "rb") as fh:
            data = self._request("POST", self._url("/tasks/create/file", "/apiv2/tasks/create/file/"),
                                 files={"file": (p.name, fh)}, data=form, timeout=300)
        if self.flavor == "cape":
            ids = (data.get("data") or {}).get("task_ids") or []
            if not ids:
                raise SandboxError(f"CAPE task yaratmadi: {data}")
            return int(ids[0])
        if "task_id" in data:
            return int(data["task_id"])
        if data.get("task_ids"):
            return int(data["task_ids"][0])
        raise SandboxError(f"Cuckoo task yaratmadi: {data}")

    def status(self, task_id: int) -> str:
        if self.flavor == "cape":
            data = self._request("GET", self._url("", f"/apiv2/tasks/status/{task_id}/"))
            return str(data.get("data", "")).lower()
        data = self._request("GET", self._url(f"/tasks/view/{task_id}", ""))
        return str((data.get("task") or {}).get("status", "")).lower()

    def wait(self, task_id: int, sleep: Callable[[float], None] = time.sleep) -> None:
        deadline = time.monotonic() + self.cfg.wait_timeout
        last = ""
        while True:
            st = self.status(task_id)
            if st != last:
                self.progress(f"Sandbox task #{task_id}: {st or '?'}")
                last = st
            if st in FINISHED_OK:
                return
            if st in FINISHED_BAD:
                raise SandboxError(f"Sandbox tahlili muvaffaqiyatsiz: {st}")
            if time.monotonic() > deadline:
                raise SandboxError(f"Sandbox natijasi {self.cfg.wait_timeout} soniyada tayyor bo'lmadi "
                                   f"(task #{task_id}, holat: {st})")
            sleep(self.cfg.poll_interval)

    def report(self, task_id: int) -> dict:
        return self._request("GET", self._url(f"/tasks/report/{task_id}",
                                              f"/apiv2/tasks/get/report/{task_id}/"), timeout=300)

    def analyze(self, path: str | os.PathLike) -> DynamicReport:
        """Yuborish -> kutish -> hisobotni o'qish."""
        task_id = self.submit(path)
        self.progress(f"Namuna sandbox'ga yuborildi: task #{task_id}")
        self.wait(task_id)
        rep = parse_report(self.report(task_id), source=self.flavor)
        rep.task_id = rep.task_id or task_id
        return rep


# --------------------------------------------------------------------------- deploy
def deploy_rule(rule_path: str | os.PathLike, cfg: CuckooConfig) -> Path:
    """YARA qoidasini sandbox'ning `binaries` qoidalar papkasiga nusxalaydi.

    Cuckoo 2.x: <CWD>/yara/binaries/      (odatda ~/.cuckoo/yara/binaries)
    CAPEv2:     <root>/data/yara/binaries/ (odatda /opt/CAPEv2/data/yara/binaries)
    Qoidalar sandbox qayta ishga tushirilganda kompilyatsiya qilinadi.
    """
    root = Path(cfg.deploy_root).expanduser()
    target_dir = root / ("data/yara/binaries" if cfg.flavor.lower() == "cape" else "yara/binaries")
    if not root.exists():
        raise SandboxError(f"Sandbox papkasi topilmadi: {root} (cuckoo.deploy_root sozlamasini tekshiring)")
    target_dir.mkdir(parents=True, exist_ok=True)
    src = Path(rule_path)
    dst = target_dir / src.name
    shutil.copyfile(src, dst)
    return dst
