"""AutoYARA veb-interfeysi (Flask).

Ishga tushirish:  autoyara web   ->  http://127.0.0.1:5000

Xavfsizlik:
  * yuklangan namuna faqat vaqtinchalik papkada turadi va tahlildan so'ng o'chiriladi;
  * namuna hech qachon ishga tushirilmaydi;
  * standart holatda faqat 127.0.0.1 da tinglaydi (autentifikatsiya yo'q).
"""

from __future__ import annotations

import copy
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, abort, render_template, request, send_from_directory
from werkzeug.utils import secure_filename

from autoyara import __version__
from autoyara.config import Config
from autoyara.pipeline import AutoYara

_SHA_DIR_RE = re.compile(r"^[0-9a-f]{16}$")
_RULE_FILE_RE = re.compile(r"^[A-Za-z0-9_]+\.yar$|^(?:analysis|generation|sandbox)\.json$")


def create_app(config: Config | None = None) -> Flask:
    base_cfg = config or Config.load()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = base_cfg.analysis.max_file_size_mb * 1024 * 1024 + 1024 * 1024
    app.config["AUTOYARA"] = base_cfg

    def output_root() -> Path:
        return Path(base_cfg.output.dir).expanduser().resolve()

    @app.context_processor
    def _globals():
        return {"version": __version__}

    @app.get("/")
    def index():
        return render_template("index.html", cfg=base_cfg)

    @app.before_request
    def _same_origin_only():
        # CSRF himoyasi: boshqa sayt brauzer orqali bu yerga forma yubora olmasligi kerak
        # (masalan, foydalanuvchi bilmagan holda --deploy bilan qoida joylash).
        if request.method == "POST":
            origin = request.headers.get("Origin") or request.headers.get("Referer")
            if origin and urlsplit(origin).netloc != request.host:
                abort(403)

    @app.post("/generate")
    def generate():
        upload = request.files.get("sample")
        if not upload or not upload.filename:
            return render_template("index.html", cfg=base_cfg, error="Namuna fayli tanlanmagan"), 400

        cfg = copy.deepcopy(base_cfg)
        provider = request.form.get("provider") or cfg.llm.provider
        if provider in ("anthropic", "openai", "ollama", "offline"):
            cfg.llm.provider = provider
        if request.form.get("model"):
            cfg.llm.model = request.form["model"].strip()
        use_sandbox = request.form.get("sandbox") == "on"
        deploy = request.form.get("deploy") == "on"

        logs: list[str] = []
        with tempfile.TemporaryDirectory(prefix="autoyara_") as tmp:
            name = secure_filename(upload.filename) or "sample.bin"
            sample_dir = Path(tmp) / "sample"      # hisobot fayli bilan nom to'qnashmasligi uchun
            sample_dir.mkdir()
            sample_path = sample_dir / name
            upload.save(sample_path)
            report_path = None
            rep_upload = request.files.get("sandbox_report")
            if rep_upload and rep_upload.filename:
                report_path = Path(tmp) / "sandbox_report.json"
                rep_upload.save(report_path)
            try:
                result = AutoYara(cfg, progress=logs.append).run(
                    sample_path, use_sandbox=use_sandbox, sandbox_report=report_path, deploy=deploy,
                )
            except Exception as exc:  # noqa: BLE001 — foydalanuvchiga xabar ko'rsatamiz
                status = 400 if isinstance(exc, ValueError) else 500   # bo'sh/katta fayl, buzilgan JSON
                return render_template("index.html", cfg=base_cfg, error=f"Xato: {exc}", logs=logs), status
        return render_template("result.html", r=result, logs=logs,
                               dir_id=result.output_dir.name if result.output_dir else None)

    @app.get("/download/<dir_id>/<filename>")
    def download(dir_id: str, filename: str):
        if not _SHA_DIR_RE.match(dir_id) or not _RULE_FILE_RE.match(filename):
            abort(404)
        folder = output_root() / dir_id
        if not (folder / filename).is_file():
            abort(404)
        return send_from_directory(folder, filename, as_attachment=True)

    @app.errorhandler(413)
    def too_large(_e):
        return render_template("index.html", cfg=base_cfg,
                               error=f"Fayl juda katta (chegara {base_cfg.analysis.max_file_size_mb} MB)"), 413

    return app
