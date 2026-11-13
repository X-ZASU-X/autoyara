"""Sandbox integratsiyasi: haqiqiy HTTP orqali (lokal soxta CAPE/Cuckoo serveri bilan) va
Windows'ga xos fayl kodlashlari (BOM)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from autoyara.config import Config, CuckooConfig
from autoyara.generation.yarautil import is_weak_standalone
from autoyara.sandbox.cuckoo import CuckooClient, SandboxError, load_report_file
from autoyara.validation import RuleValidator

REPORT = {
    "info": {"id": 7}, "malscore": 8.5, "detections": [{"family": "TestFam"}],
    "signatures": [{"name": "creates_service", "description": "x", "severity": 3}],
    "behavior": {"summary": {"mutex": ["Global\\TestMutex"]}},
    "network": {"domains": [{"domain": "evil.example"}, {"domain": "www.msftconnecttest.com"}],
                "hosts": [{"ip": "8.8.8.8"}, {"ip": "192.0.2.5"}]},
}


class _Handler(BaseHTTPRequestHandler):
    states = ["pending", "running", "reported"]
    calls: list[str] = []

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.calls.append(f"POST {self.path} {self.headers.get('Authorization')}")
        if self.path == "/apiv2/tasks/create/file/":
            return self._send(200, {"error": False, "data": {"task_ids": [7]}})
        self._send(404, "")

    def do_GET(self):
        self.calls.append(f"GET {self.path}")
        if self.path == "/apiv2/tasks/status/7/":
            st = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            return self._send(200, {"error": False, "data": st})
        if self.path == "/apiv2/tasks/get/report/7/":
            return self._send(200, REPORT)
        if self.path.startswith("/html"):
            return self._send(200, "<!DOCTYPE html><html><title>Agent</title></html>", "text/html")
        self._send(404, "")


@pytest.fixture
def server():
    _Handler.states = ["pending", "running", "reported"]
    _Handler.calls = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _cfg(url, **kw):
    return CuckooConfig(url=url, flavor="cape", api_token="tok", poll_interval=0, wait_timeout=10, **kw)


def test_cape_full_cycle_over_http(server, tmp_path):
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ" + b"\0" * 100)
    rep = CuckooClient(_cfg(server)).analyze(sample)
    assert rep.task_id == 7 and rep.family == ["TestFam"] and rep.score == 8.5
    assert rep.domains == ["evil.example"] and rep.hosts == ["192.0.2.5"]   # shovqin filtrlangan
    assert _Handler.calls[0] == "POST /apiv2/tasks/create/file/ Token tok"
    assert _Handler.calls.count("GET /apiv2/tasks/status/7/") == 3


def test_wrong_url_gives_actionable_404(server, tmp_path):
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    cfg = _cfg(server)
    cfg.flavor = "cuckoo"          # CAPE serveriga Cuckoo yo'llari bilan murojaat
    with pytest.raises(SandboxError, match=r"404.*flavor"):
        CuckooClient(cfg).submit(sample)


def test_html_page_is_not_mistaken_for_api(server):
    with pytest.raises(SandboxError, match="HTML sahifa.*Cuckoo/CAPE API emas"):
        CuckooClient(_cfg(server + "/html")).status(1)


# --------------------------------------------------------------------------- BOM (Windows)
def test_toml_with_utf8_bom_loads(tmp_path):
    p = tmp_path / "autoyara.toml"
    p.write_bytes(b"\xef\xbb\xbf" + b'[cuckoo]\nflavor = "cape"\npoll_interval = 3\n')
    cfg = Config.load(p)
    assert cfg.cuckoo.flavor == "cape" and cfg.cuckoo.poll_interval == 3


def test_report_json_with_utf8_bom_loads(tmp_path):
    p = tmp_path / "report.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps(REPORT).encode())
    assert load_report_file(p).family == ["TestFam"]


# --------------------------------------------------------------------------- API nomlari
def test_long_windows_api_name_is_weak():
    assert is_weak_standalone("NetScheduleJobAdd")              # 17 belgi, lekin Windows API
    assert not is_weak_standalone("malwareanalysisbook.com")


def test_api_name_alone_as_x_is_rejected():
    sample = b"MZ" + b"\0" * 64 + b"NetScheduleJobAdd\0" + b"\0" * 64
    rule = ('rule t { meta: hash = "h" strings: $x1 = "NetScheduleJobAdd" ascii '
            'condition: uint16(0) == 0x5A4D and $x1 }')
    res = RuleValidator().validate(rule, sample)
    assert not res.ok and res.weak_standalone
    assert any("Windows API" in w and "$x1" in w for w in res.warnings)
