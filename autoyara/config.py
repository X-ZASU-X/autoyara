"""Konfiguratsiya: autoyara.toml fayli + muhit o'zgaruvchilari + CLI parametrlari."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # Python 3.10: `pip install tomli`
    import tomli as tomllib  # type: ignore[no-redef]

# Umumiy nomli "config.toml" qidirilmaydi: joriy papkadagi boshqa dasturning fayli
# tasodifan yuklanib qolmasligi kerak.
DEFAULT_CONFIG_NAMES = ("autoyara.toml",)

# Har bir provayder uchun standart qiymatlar
PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "anthropic": {
        "model": "claude-sonnet-5-5",
        "base_url": "https://api.anthropic.com",
        "api_key_env": "ANTHROPIC_API_KEY",
    },
    "openai": {
        "model": "gpt-4.1-mini",
        "base_url": "https://api.openai.com/v1",
        "api_key_env": "OPENAI_API_KEY",
    },
    # Ollama'ning o'z API'si (/api/chat) ishlatiladi: unda kontekst hajmini (num_ctx) berish mumkin
    "ollama": {
        "model": "qwen2.5-coder:7b",
        "base_url": "http://localhost:11434",
        "api_key_env": "",
    },
    "offline": {"model": "template", "base_url": "", "api_key_env": ""},
}


@dataclass
class LLMConfig:
    provider: str = "offline"          # anthropic | openai | ollama | offline
    model: str = ""
    api_key: str = ""                  # tavsiya etilmaydi — api_key_env ishlating
    api_key_env: str = ""
    base_url: str = ""
    temperature: float | None = None   # None => yuborilmaydi (provayder standarti)
    max_tokens: int = 2048
    max_attempts: int = 3              # generatsiya + tuzatish urinishlari soni
    timeout: int = 0                   # soniya; 0 => provayder standarti (bulut: 120, ollama: 900)
    num_ctx: int = 16384               # faqat ollama: kontekst oynasi (standart 4096 promptni kesadi)
    anthropic_version: str = "2023-06-01"

    def resolved_timeout(self) -> int:
        if self.timeout:
            return self.timeout
        # Lokal model protsessorda ishlaydi va birinchi so'rovda diskdan yuklanadi
        return 900 if self.provider == "ollama" else 120

    def _default(self, key: str) -> str:
        return PROVIDER_DEFAULTS.get(self.provider, {}).get(key, "")

    def resolved_model(self) -> str:
        return self.model or self._default("model")

    def resolved_base_url(self) -> str:
        return (self.base_url or self._default("base_url")).rstrip("/")

    def resolved_api_key(self) -> str:
        if self.api_key:
            return self.api_key
        env = self.api_key_env or self._default("api_key_env")
        return os.environ.get(env, "") if env else ""


@dataclass
class AnalysisConfig:
    min_string_length: int = 6
    max_candidate_strings: int = 60    # LLM'ga beriladigan nomzod satrlar soni
    max_file_size_mb: int = 64
    goodware_db: str = ""              # `autoyara goodware build` bilan yaratiladi


@dataclass
class ValidationConfig:
    goodware_dir: str = ""             # false-positive tekshiruvi uchun toza fayllar
    max_goodware_files: int = 2000
    max_goodware_file_mb: int = 32
    require_grounded_strings: bool = True


@dataclass
class CuckooConfig:
    enabled: bool = False
    url: str = "http://127.0.0.1:8090"
    flavor: str = "cuckoo"             # cuckoo (2.x REST API) | cape (CAPEv2 apiv2)
    api_token: str = ""
    api_token_env: str = "CUCKOO_API_TOKEN"
    verify_ssl: bool = True
    wait_timeout: int = 1200           # natijani kutish (soniya)
    poll_interval: int = 15
    analysis_timeout: int = 120        # VM ichidagi tahlil davomiyligi
    machine: str = ""
    package: str = ""
    options: str = ""
    deploy_root: str = "~/.cuckoo"     # Cuckoo CWD yoki /opt/CAPEv2

    def resolved_token(self) -> str:
        if self.api_token:
            return self.api_token
        return os.environ.get(self.api_token_env, "") if self.api_token_env else ""


@dataclass
class OutputConfig:
    dir: str = "output"
    author: str = "AutoYARA"


@dataclass
class Config:
    llm: LLMConfig = field(default_factory=LLMConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    validation: ValidationConfig = field(default_factory=ValidationConfig)
    cuckoo: CuckooConfig = field(default_factory=CuckooConfig)
    output: OutputConfig = field(default_factory=OutputConfig)

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "Config":
        """Konfiguratsiyani yuklaydi. Yo'l berilmasa AUTOYARA_CONFIG yoki
        joriy papkadagi autoyara.toml qidiriladi; topilmasa standart qiymatlar."""
        cfg = cls()
        candidate: Path | None = None
        if path:
            candidate = Path(path).expanduser()
            if not candidate.is_file():
                raise FileNotFoundError(f"Konfiguratsiya fayli topilmadi: {candidate}")
        elif os.environ.get("AUTOYARA_CONFIG"):
            candidate = Path(os.environ["AUTOYARA_CONFIG"]).expanduser()
            if not candidate.is_file():
                raise FileNotFoundError(f"AUTOYARA_CONFIG ko'rsatgan fayl topilmadi: {candidate}")
        else:
            for name in DEFAULT_CONFIG_NAMES:
                if Path(name).is_file():
                    candidate = Path(name)
                    break
        if candidate and candidate.is_file():
            # utf-8-sig: Windows Bloknoti / PowerShell faylni BOM bilan saqlaydi, tomllib esa BOM'ni rad etadi
            try:
                text = candidate.read_text(encoding="utf-8-sig")
            except UnicodeDecodeError as exc:
                raise ValueError(f"{candidate}: fayl UTF-8 kodlashda emas ({exc})") from exc
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                    raise ValueError(f"{candidate}: TOML sintaksis xatosi: {exc}") from exc
            try:
                _apply(cfg, data)
            except ValueError as exc:
                raise ValueError(f"{candidate}: {exc}") from exc
        return cfg


# Qiymati None bo'lishi mumkin bo'lgan float maydonlar
_OPTIONAL_FLOATS = {"temperature"}


def _apply(obj: Any, data: dict, section: str = "") -> None:
    """TOML lug'atini dataclass maydonlariga (ichma-ich) yozadi.

    Noma'lum kalitlar va noto'g'ri turdagi qiymatlar xato hisoblanadi — aks holda
    yozuvdagi xato (masalan `goodware-dir`) jimgina e'tiborsiz qolardi.
    """
    known = {f.name for f in fields(obj)}
    for key, value in data.items():
        where = f"{section}.{key}" if section else key
        if key not in known:
            hint = f" (mumkin: {', '.join(sorted(known))})"
            raise ValueError(f"noma'lum sozlama '{where}'{hint}")
        current = getattr(obj, key)
        if is_dataclass(current):
            if not isinstance(value, dict):
                raise ValueError(f"'{where}' bo'lim ([{key}]) bo'lishi kerak")
            _apply(current, value, where)
            continue
        setattr(obj, key, _coerce(where, key, current, value))


def _coerce(where: str, key: str, current: Any, value: Any) -> Any:
    if key in _OPTIONAL_FLOATS:
        if value in ("", None):
            return None
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        raise ValueError(f"'{where}' son bo'lishi kerak, berilgan: {value!r}")
    if isinstance(current, bool):
        if isinstance(value, bool):
            return value
        raise ValueError(f"'{where}' true/false bo'lishi kerak, berilgan: {value!r}")
    if isinstance(current, int):
        if isinstance(value, int) and not isinstance(value, bool):
            if value < 0:
                raise ValueError(f"'{where}' manfiy bo'lishi mumkin emas: {value}")
            return value
        raise ValueError(f"'{where}' butun son bo'lishi kerak, berilgan: {value!r}")
    if isinstance(current, str):
        if isinstance(value, str):
            return value
        raise ValueError(f"'{where}' matn (\"...\") bo'lishi kerak, berilgan: {value!r}")
    return value
