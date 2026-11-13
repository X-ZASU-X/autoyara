"""LLM provayderlari bilan ishlash (faqat `requests` orqali — qo'shimcha SDK shart emas).

Qo'llab-quvvatlanadi:
  * anthropic — Claude (Messages API)
  * openai    — OpenAI Chat Completions API
  * ollama    — lokal modellar (OpenAI-mos API: http://localhost:11434/v1)
  * offline   — LLM ishlatilmaydi (shablon generator)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import requests

from autoyara.config import LLMConfig


class LLMError(RuntimeError):
    """LLM so'rovi bajarilmadi (tarmoq, kalit, limit va h.k.)."""


@dataclass
class Message:
    role: str      # "user" | "assistant"
    content: str


class LLMClient(Protocol):
    name: str

    def chat(self, system: str, messages: list[Message]) -> str: ...


def _error_text(resp: requests.Response) -> str:
    try:
        data = resp.json()
        err = data.get("error", data) if isinstance(data, dict) else data
        if isinstance(err, dict):
            return str(err.get("message") or err)
        return str(err)
    except ValueError:
        return resp.text[:500]


def _json_body(resp: requests.Response, provider: str):
    try:
        return resp.json()
    except ValueError as exc:
        raise LLMError(f"{provider} JSON bo'lmagan javob qaytardi: {resp.text[:300]}") from exc


class AnthropicClient:
    def __init__(self, cfg: LLMConfig, session: requests.Session | None = None):
        self.cfg = cfg
        self.model = cfg.resolved_model()
        self.name = f"anthropic:{self.model}"
        self.url = cfg.resolved_base_url() + "/v1/messages"
        self.api_key = cfg.resolved_api_key()
        self.session = session or requests.Session()
        if not self.api_key:
            raise LLMError("Anthropic API kaliti topilmadi. ANTHROPIC_API_KEY muhit o'zgaruvchisini o'rnating.")

    def chat(self, system: str, messages: list[Message]) -> str:
        body: dict = {
            "model": self.model,
            "max_tokens": self.cfg.max_tokens,
            "system": system,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
        }
        if self.cfg.temperature is not None:
            body["temperature"] = self.cfg.temperature
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": self.cfg.anthropic_version,
            "content-type": "application/json",
        }
        resp = _post(self.session, self.url, body, headers, self.cfg, "Anthropic API")
        if resp.status_code != 200:
            raise LLMError(f"Anthropic API xatosi {resp.status_code}: {_error_text(resp)}")
        data = _json_body(resp, "Anthropic")
        blocks = data.get("content") if isinstance(data, dict) else None
        if not isinstance(blocks, list):
            raise LLMError(f"Anthropic kutilmagan javob qaytardi: {str(data)[:300]}")
        text = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        if not text:
            raise LLMError(f"Anthropic bo'sh javob qaytardi (stop_reason={data.get('stop_reason')})")
        return text


class OpenAICompatibleClient:
    """OpenAI va unga mos API'lar (Ollama, LM Studio, vLLM ...)."""

    def __init__(self, cfg: LLMConfig, session: requests.Session | None = None):
        self.cfg = cfg
        self.model = cfg.resolved_model()
        self.name = f"{cfg.provider}:{self.model}"
        self.url = cfg.resolved_base_url() + "/chat/completions"
        self.api_key = cfg.resolved_api_key()
        self.session = session or requests.Session()
        if cfg.provider == "openai" and not self.api_key:
            raise LLMError("OpenAI API kaliti topilmadi. OPENAI_API_KEY muhit o'zgaruvchisini o'rnating.")

    def chat(self, system: str, messages: list[Message]) -> str:
        body: dict = {
            "model": self.model,
            "max_tokens": self.cfg.max_tokens,
            "messages": [{"role": "system", "content": system}]
                        + [{"role": m.role, "content": m.content} for m in messages],
        }
        if self.cfg.temperature is not None:
            body["temperature"] = self.cfg.temperature
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        resp = _post(self.session, self.url, body, headers, self.cfg, f"{self.cfg.provider} API")
        if resp.status_code != 200:
            raise LLMError(f"{self.cfg.provider} API xatosi {resp.status_code}: {_error_text(resp)}")
        data = _json_body(resp, self.cfg.provider)
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"{self.cfg.provider} kutilmagan javob qaytardi: {str(data)[:300]}") from exc
        if not text:
            raise LLMError(f"{self.cfg.provider} bo'sh javob qaytardi")
        return text


class OllamaClient:
    """Ollama'ning o'z API'si (/api/chat).

    OpenAI-mos /v1 API'dan farqi: kontekst oynasi (`num_ctx`) beriladi. Ollama standart
    holatda 4096 token ishlatadi va undan uzun promptning boshini jimgina kesib tashlaydi —
    tuzatish siklida suhbat uzayganda model nomzod satrlar ro'yxatini "unutardi".
    """

    def __init__(self, cfg: LLMConfig, session: requests.Session | None = None):
        self.cfg = cfg
        self.model = cfg.resolved_model()
        self.name = f"ollama:{self.model}"
        base = cfg.resolved_base_url()
        if base.endswith("/v1"):          # eski konfiguratsiyalardagi OpenAI-mos manzil
            base = base[:-3]
        self.url = base + "/api/chat"
        self.session = session or requests.Session()

    def chat(self, system: str, messages: list[Message]) -> str:
        options: dict = {"num_ctx": self.cfg.num_ctx, "num_predict": self.cfg.max_tokens}
        if self.cfg.temperature is not None:
            options["temperature"] = self.cfg.temperature
        body = {
            "model": self.model,
            "stream": False,
            "options": options,
            "messages": [{"role": "system", "content": system}]
                        + [{"role": m.role, "content": m.content} for m in messages],
        }
        resp = _post(self.session, self.url, body, {"content-type": "application/json"}, self.cfg, "Ollama")
        if resp.status_code == 404 and "not found" in _error_text(resp).lower():
            raise LLMError(f"Ollama'da '{self.model}' modeli yo'q. Yuklab oling: ollama pull {self.model}")
        if resp.status_code != 200:
            raise LLMError(f"Ollama xatosi {resp.status_code}: {_error_text(resp)}")
        data = _json_body(resp, "Ollama")
        try:
            text = data["message"]["content"] or ""
        except (KeyError, TypeError) as exc:
            raise LLMError(f"Ollama kutilmagan javob qaytardi: {str(data)[:300]}") from exc
        if not text:
            raise LLMError("Ollama bo'sh javob qaytardi")
        return text


def _post(session: requests.Session, url: str, body: dict, headers: dict, cfg: LLMConfig,
          label: str) -> requests.Response:
    """So'rov yuboradi; tarmoq xatolarini tushunarli LLMError'ga aylantiradi."""
    timeout = cfg.resolved_timeout()
    try:
        return session.post(url, json=body, headers=headers, timeout=timeout)
    except requests.Timeout as exc:
        hint = (" Lokal model protsessorda sekin ishlaydi: [llm] timeout ni oshiring yoki kichikroq "
                "model tanlang." if cfg.provider == "ollama" else "")
        raise LLMError(f"{label} {timeout} soniyada javob bermadi.{hint}") from exc
    except requests.ConnectionError as exc:
        hint = " (Ollama ishga tushirilganmi? `ollama serve`)" if cfg.provider == "ollama" else ""
        raise LLMError(f"{label}'ga ulanib bo'lmadi{hint}: {exc}") from exc
    except requests.RequestException as exc:
        raise LLMError(f"{label} so'rovi bajarilmadi: {exc}") from exc


def make_client(cfg: LLMConfig) -> LLMClient | None:
    """Konfiguratsiyaga mos klientni qaytaradi; `offline` uchun None."""
    provider = (cfg.provider or "offline").lower()
    if provider == "offline":
        return None
    if provider == "anthropic":
        return AnthropicClient(cfg)
    if provider == "ollama":
        return OllamaClient(cfg)
    if provider == "openai":
        return OpenAICompatibleClient(cfg)
    raise LLMError(f"Noma'lum LLM provayderi: {cfg.provider} (anthropic | openai | ollama | offline)")
