from __future__ import annotations

import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(FIXTURES))

from make_sample import build_clean_pe, build_fake_pe  # noqa: E402

from autoyara.config import Config  # noqa: E402


@pytest.fixture
def sample_bytes() -> bytes:
    return build_fake_pe()


@pytest.fixture
def sample_path(tmp_path: Path, sample_bytes: bytes) -> Path:
    p = tmp_path / "fake_malware.exe"
    p.write_bytes(sample_bytes)
    return p


@pytest.fixture
def goodware_dir(tmp_path: Path) -> Path:
    d = tmp_path / "goodware"
    d.mkdir()
    (d / "clean.exe").write_bytes(build_clean_pe())
    (d / "readme.txt").write_text("Software\\Microsoft\\Windows\\CurrentVersion\\Run is a registry key.\n")
    (d / "notes.txt").write_text("TestBot keylogger started\n", encoding="utf-16-le")
    return d


@pytest.fixture
def cuckoo_report_path() -> Path:
    return FIXTURES / "cuckoo_report.json"


@pytest.fixture
def config(tmp_path: Path, goodware_dir: Path) -> Config:
    cfg = Config()
    cfg.output.dir = str(tmp_path / "out")
    cfg.validation.goodware_dir = str(goodware_dir)
    return cfg


class FakeLLM:
    """Oldindan yozilgan javoblarni qaytaruvchi soxta LLM klienti."""

    name = "fake:test"

    def __init__(self, responses: list[str]):
        self.responses = list(responses)
        self.calls: list[list] = []

    def chat(self, system, messages):
        self.calls.append(list(messages))
        if not self.responses:
            raise AssertionError("FakeLLM: javoblar tugadi")
        return self.responses.pop(0)


@pytest.fixture
def fake_llm_cls():
    return FakeLLM
