"""AutoYARA buyruqlar qatori interfeysi.

Misollar:
    autoyara analyze namuna.exe
    autoyara generate namuna.exe --provider anthropic --goodware-dir C:\\Windows\\System32
    autoyara generate namuna.exe --sandbox            # Cuckoo/CAPE'ga yuborib, keyin qoida yaratish
    autoyara generate namuna.exe --sandbox-report report.json
    autoyara validate qoida.yar namuna.exe --goodware-dir toza_fayllar/
    autoyara prompt namuna.exe                        # LLM'ga yuboriladigan promptni ko'rish
    autoyara goodware build toza_fayllar/ -o goodware.json.gz
    autoyara cuckoo submit namuna.exe | cuckoo report 42 | cuckoo deploy qoida.yar
    autoyara web
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from autoyara import __version__
from autoyara.config import Config


def _setup_console() -> None:
    # Windows konsoli (cp125x) o'zbekcha/maxsus belgilarda yiqilmasligi uchun
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def _progress(msg: str) -> None:
    print(f"[*] {msg}", file=sys.stderr, flush=True)


def _load_config(args: argparse.Namespace) -> Config:
    cfg = Config.load(getattr(args, "config", None))
    # CLI parametrlari konfiguratsiya faylidan ustun turadi
    if getattr(args, "provider", None):
        cfg.llm.provider = args.provider
    if getattr(args, "model", None):
        cfg.llm.model = args.model
    if getattr(args, "base_url", None):
        cfg.llm.base_url = args.base_url
    if getattr(args, "attempts", None):
        cfg.llm.max_attempts = args.attempts
    if getattr(args, "goodware_dir", None):
        cfg.validation.goodware_dir = args.goodware_dir
    if getattr(args, "goodware_db", None):
        cfg.analysis.goodware_db = args.goodware_db
    if getattr(args, "out", None):
        cfg.output.dir = args.out
    if getattr(args, "author", None):
        cfg.output.author = args.author
    if getattr(args, "cuckoo_url", None):
        cfg.cuckoo.url = args.cuckoo_url
    if getattr(args, "flavor", None):
        cfg.cuckoo.flavor = args.flavor
    return cfg


# --------------------------------------------------------------------------- buyruqlar
def cmd_analyze(args: argparse.Namespace) -> int:
    from autoyara.analysis import StaticAnalyzer

    cfg = _load_config(args)
    report = StaticAnalyzer(cfg.analysis).analyze(args.sample)
    if args.json:
        print(json.dumps(report.to_dict(include_strings=args.strings), ensure_ascii=False, indent=1))
    else:
        print("\n".join(report.summary_lines()))
        for w in report.warnings:
            print(f"! {w}")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    from autoyara.pipeline import AutoYara

    cfg = _load_config(args)
    yara_tool = AutoYara(cfg, progress=_progress)
    result = yara_tool.run(
        args.sample,
        use_sandbox=args.sandbox or cfg.cuckoo.enabled,
        sandbox_report=args.sandbox_report,
        deploy=args.deploy,
        save=not args.no_save,
    )
    if result.dynamic:
        print("\n".join(result.dynamic.summary_lines()), file=sys.stderr)
    print(file=sys.stderr)
    if result.best:
        if result.best.explanation:
            print("LLM izohi: " + result.best.explanation, file=sys.stderr)
        print("\n".join(result.best.validation.summary_lines()), file=sys.stderr)
        print(file=sys.stderr)
        print(result.rule)
    for n in result.notes:
        print(f"! {n}", file=sys.stderr)
    if result.rule_path:
        print(f"Qoida fayli: {result.rule_path}", file=sys.stderr)
    return 0 if result.ok else 2


def cmd_validate(args: argparse.Namespace) -> int:
    from autoyara.analysis.goodware import GoodwareDB
    from autoyara.validation import RuleValidator

    cfg = _load_config(args)
    rule = Path(args.rule).read_text(encoding="utf-8-sig")
    sample = Path(args.sample).read_bytes()
    db = GoodwareDB.load(cfg.analysis.goodware_db) if cfg.analysis.goodware_db else None
    res = RuleValidator(
        goodware_dir=cfg.validation.goodware_dir or None, goodware_db=db,
        max_goodware_files=cfg.validation.max_goodware_files,
        max_goodware_file_mb=cfg.validation.max_goodware_file_mb,
        require_grounded=cfg.validation.require_grounded_strings, progress=_progress,
    ).validate(rule, sample)
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=1))
    else:
        print("\n".join(res.summary_lines()))
    return 0 if res.ok else 2


def cmd_prompt(args: argparse.Namespace) -> int:
    from autoyara.llm.prompts import SYSTEM_PROMPT
    from autoyara.pipeline import AutoYara
    from autoyara.sandbox import load_report_file

    cfg = _load_config(args)
    tool = AutoYara(cfg)
    report = tool.analyze(args.sample)
    dynamic = load_report_file(args.sandbox_report) if args.sandbox_report else None
    print("===== SYSTEM =====")
    print(SYSTEM_PROMPT)
    print("\n===== USER =====")
    print(tool.build_prompt(report, tool.candidates_for(report), dynamic))
    return 0


def cmd_goodware(args: argparse.Namespace) -> int:
    from autoyara.analysis.goodware import GoodwareDB

    cfg = _load_config(args)

    def prog(n: int, path: str) -> None:
        if n % 100 == 0:
            _progress(f"{n} ta fayl: {path}")

    db = GoodwareDB.build(args.directory, min_len=cfg.analysis.min_string_length,
                          max_files=args.max_files, max_file_mb=cfg.validation.max_goodware_file_mb,
                          progress=prog)
    out = db.save(args.output)
    print(f"Goodware bazasi: {out} - {db.files} ta fayl, {len(db)} ta noyob satr")
    print(f"Ishlatish uchun autoyara.toml ga yozing:  [analysis]  goodware_db = \"{out.as_posix()}\"")
    return 0


def cmd_cuckoo(args: argparse.Namespace) -> int:
    from autoyara.sandbox import CuckooClient, deploy_rule, load_report_file, parse_report

    cfg = _load_config(args)
    if args.cuckoo_cmd == "parse":
        rep = load_report_file(args.report_file)
        print("\n".join(rep.summary_lines()))
        return 0
    if args.cuckoo_cmd == "deploy":
        dst = deploy_rule(args.rule, cfg.cuckoo)
        print(f"Qoida joylandi: {dst}\nKuchga kirishi uchun Cuckoo/CAPE'ni qayta ishga tushiring.")
        return 0
    client = CuckooClient(cfg.cuckoo, progress=_progress)
    if args.cuckoo_cmd == "submit":
        task = client.submit(args.sample)
        print(f"Task yaratildi: #{task}")
        if args.wait:
            client.wait(task)
            print("\n".join(parse_report(client.report(task), source=cfg.cuckoo.flavor).summary_lines()))
        return 0
    if args.cuckoo_cmd == "status":
        print(client.status(args.task_id))
        return 0
    if args.cuckoo_cmd == "report":
        data = client.report(args.task_id)
        if args.output:
            Path(args.output).write_text(json.dumps(data, indent=1), encoding="utf-8")
            print(f"Hisobot saqlandi: {args.output}")
        print("\n".join(parse_report(data, source=cfg.cuckoo.flavor).summary_lines()))
        return 0
    return 1


def cmd_web(args: argparse.Namespace) -> int:
    from autoyara.web.app import create_app

    cfg = _load_config(args)
    app = create_app(cfg)
    if args.host not in ("127.0.0.1", "localhost"):
        print("DIQQAT: veb-interfeys autentifikatsiyasiz. Uni faqat ishonchli tarmoqda oching.", file=sys.stderr)
    print(f"Veb-interfeys: http://{args.host}:{args.port}", file=sys.stderr)
    app.run(host=args.host, port=args.port, debug=False)
    return 0


EXAMPLE_CONFIG = """\
# AutoYARA sozlamalari. API kalitlarini bu faylga emas, muhit o'zgaruvchilariga yozing:
#   PowerShell:  $env:ANTHROPIC_API_KEY = "sk-ant-..."
#   bash:        export ANTHROPIC_API_KEY=sk-ant-...

[llm]
provider = "offline"          # anthropic | openai | ollama | offline
model = ""                    # bo'sh: provayder standarti (anthropic: claude-sonnet-5-5, ollama: qwen2.5-coder:7b)
max_attempts = 3              # LLM generatsiya + tuzatish urinishlari
max_tokens = 2048
timeout = 0                   # soniya; 0 = provayder standarti (bulut API: 120, ollama: 900)
num_ctx = 16384               # faqat ollama: kontekst oynasi (Ollama standarti 4096 promptni kesadi)

[analysis]
min_string_length = 6
max_candidate_strings = 60
max_file_size_mb = 64
goodware_db = ""              # autoyara goodware build ... bilan yaratilgan fayl

[validation]
goodware_dir = ""             # masalan "C:/Windows/System32" — false-positive tekshiruvi uchun
max_goodware_files = 2000
require_grounded_strings = true

[cuckoo]
enabled = false
url = "http://127.0.0.1:8090" # Cuckoo 2.x: `cuckoo api` (8090); CAPEv2: http://host:8000
flavor = "cuckoo"             # cuckoo | cape
api_token_env = "CUCKOO_API_TOKEN"
analysis_timeout = 120
wait_timeout = 1200
poll_interval = 15
deploy_root = "~/.cuckoo"     # CAPEv2 uchun: /opt/CAPEv2

[output]
dir = "output"
author = "AutoYARA"
"""


def cmd_init(args: argparse.Namespace) -> int:
    p = Path(args.path)
    if p.exists() and not args.force:
        print(f"{p} allaqachon mavjud (ustiga yozish uchun --force)", file=sys.stderr)
        return 1
    p.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    print(f"Namuna konfiguratsiya yaratildi: {p}")
    return 0


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="autoyara",
        description="Statik tahlil + LLM yordamida YARA qoidalarini avtomatik yaratish (Cuckoo integratsiyasi bilan)",
    )
    ap.add_argument("--version", action="version", version=f"autoyara {__version__}")
    ap.add_argument("-c", "--config", help="autoyara.toml yo'li")
    sub = ap.add_subparsers(dest="command", required=True)

    def llm_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument("--provider", choices=["anthropic", "openai", "ollama", "offline"])
        p.add_argument("--model", help="model nomi (masalan claude-sonnet-5-5, gpt-4.1-mini, llama3.1)")
        p.add_argument("--base-url", help="API manzili (Ollama/LM Studio uchun)")
        p.add_argument("--attempts", type=int, help="LLM urinishlari soni")

    def val_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument("--goodware-dir", help="false-positive tekshiruvi uchun toza fayllar papkasi")
        p.add_argument("--goodware-db", help="goodware satrlar bazasi (.json.gz)")

    p = sub.add_parser("analyze", help="statik tahlil natijasini chiqarish")
    p.add_argument("sample")
    p.add_argument("--json", action="store_true", help="to'liq natija JSON formatida")
    p.add_argument("--strings", type=int, default=300, help="JSON'dagi satrlar soni")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("generate", help="YARA qoidasini yaratish (to'liq jarayon)")
    p.add_argument("sample")
    llm_opts(p)
    val_opts(p)
    p.add_argument("--sandbox", action="store_true", help="namunani Cuckoo/CAPE'ga yuborib dinamik tahlil qilish")
    p.add_argument("--sandbox-report", help="tayyor Cuckoo/CAPE report.json faylidan foydalanish")
    p.add_argument("--cuckoo-url")
    p.add_argument("--flavor", choices=["cuckoo", "cape"])
    p.add_argument("--deploy", action="store_true", help="yaroqli qoidani sandbox'ga joylash")
    p.add_argument("-o", "--out", help="natijalar papkasi (standart: output)")
    p.add_argument("--author")
    p.add_argument("--no-save", action="store_true")
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("validate", help="tayyor YARA qoidasini tekshirish")
    p.add_argument("rule")
    p.add_argument("sample")
    val_opts(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("prompt", help="LLM'ga yuboriladigan promptni ko'rsatish")
    p.add_argument("sample")
    p.add_argument("--goodware-db")
    p.add_argument("--sandbox-report")
    p.set_defaults(func=cmd_prompt)

    p = sub.add_parser("goodware", help="toza fayllar satrlar bazasi")
    gsub = p.add_subparsers(dest="goodware_cmd", required=True)
    g = gsub.add_parser("build", help="papkadan baza yaratish")
    g.add_argument("directory")
    g.add_argument("-o", "--output", default="goodware.json.gz")
    g.add_argument("--max-files", type=int, default=5000)
    p.set_defaults(func=cmd_goodware)

    p = sub.add_parser("cuckoo", help="Cuckoo Sandbox / CAPEv2 bilan ishlash")
    p.add_argument("--cuckoo-url")
    p.add_argument("--flavor", choices=["cuckoo", "cape"])
    csub = p.add_subparsers(dest="cuckoo_cmd", required=True)
    c = csub.add_parser("submit", help="namunani yuborish")
    c.add_argument("sample")
    c.add_argument("--wait", action="store_true", help="natijani kutish va qisqacha chiqarish")
    c = csub.add_parser("status", help="task holati")
    c.add_argument("task_id", type=int)
    c = csub.add_parser("report", help="task hisobotini olish")
    c.add_argument("task_id", type=int)
    c.add_argument("-o", "--output", help="JSON'ni faylga saqlash")
    c = csub.add_parser("parse", help="report.json faylini o'qib, qisqacha chiqarish")
    c.add_argument("report_file")
    c = csub.add_parser("deploy", help="qoidani sandbox'ning yara papkasiga joylash")
    c.add_argument("rule")
    p.set_defaults(func=cmd_cuckoo)

    p = sub.add_parser("web", help="veb-interfeysni ishga tushirish")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("init", help="namuna autoyara.toml yaratish")
    p.add_argument("path", nargs="?", default="autoyara.toml")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init)
    return ap


def main(argv: list[str] | None = None) -> int:
    _setup_console()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"Xato: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:   # ruxsat yo'q, papka berilgan, disk xatosi ...
        print(f"Xato: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("To'xtatildi", file=sys.stderr)
        return 130
    except Exception as exc:  # foydalanuvchiga tushunarli xabar
        from autoyara.llm.client import LLMError
        from autoyara.sandbox.cuckoo import SandboxError

        if isinstance(exc, (LLMError, SandboxError, ValueError)):
            print(f"Xato: {exc}", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    raise SystemExit(main())
