import json

import pytest

from autoyara.config import LLMConfig
from autoyara.llm.client import (
    AnthropicClient, LLMError, Message, OllamaClient, OpenAICompatibleClient, make_client,
)
from autoyara.pipeline import AutoYara

HALLUCINATED = '''I used the mutex.
```yara
rule AutoYARA_fake {
  strings:
    $x1 = "Global\\\\AutoYaraTestMutex_7f3a91" ascii
    $x2 = "Global\\\\SomeOtherMutex" ascii
  condition: uint16(0) == 0x5A4D and all of them
}
```'''

FIXED = '''Removed the invented mutex.
```yara
rule AutoYARA_fake {
  meta:
    description = "TestBot" author = "AutoYARA" hash = "x"
  strings:
    $x1 = "Global\\\\AutoYaraTestMutex_7f3a91" ascii
    $x2 = "http://update-check.evil-test.xyz/gate.php?id=%s&os=%s" ascii
  condition: uint16(0) == 0x5A4D and filesize < 64KB and all of them
}
```'''


def test_llm_repair_loop(sample_path, config, fake_llm_cls):
    llm = fake_llm_cls([HALLUCINATED, FIXED])
    result = AutoYara(config, llm_client=llm).run(sample_path)
    assert result.ok
    assert len(result.attempts) == 2 and result.best.number == 2
    assert result.best.source == "llm:fake:test"
    # 2-chaqiruvda LLM'ga xato haqida aniq ma'lumot berilgan
    repair = llm.calls[1][-1].content
    assert "SomeOtherMutex" not in repair or "$x2" in repair
    assert "do not occur in the sample" in repair
    # natijalar saqlangan
    assert result.rule_path.is_file()
    gen = json.loads((result.output_dir / "generation.json").read_text(encoding="utf-8"))
    assert gen["ok"] and len(gen["attempts"]) == 2


def test_prompt_contains_data_and_security_notice(sample_path, config, fake_llm_cls):
    llm = fake_llm_cls([FIXED])
    AutoYara(config, llm_client=llm).run(sample_path, save=False)
    prompt = llm.calls[0][0].content
    assert "<sample_data>" in prompt and "update-check.evil-test.xyz" in prompt
    assert "suggested_filesize" in prompt


def test_fallback_to_template_when_llm_fails(sample_path, config, fake_llm_cls):
    llm = fake_llm_cls(["no rule", "still no rule", "nothing"])
    result = AutoYara(config, llm_client=llm).run(sample_path)
    assert result.ok
    assert result.best.source == "template"
    assert len(result.attempts) == 4


def test_offline_mode(sample_path, config):
    config.llm.provider = "offline"
    result = AutoYara(config).run(sample_path)
    assert result.ok and result.best.source == "template"
    assert result.best.validation.goodware_scanned == 3


def test_sandbox_report_is_added_to_prompt(sample_path, config, cuckoo_report_path, fake_llm_cls):
    llm = fake_llm_cls([FIXED])
    result = AutoYara(config, llm_client=llm).run(sample_path, sandbox_report=cuckoo_report_path)
    assert result.dynamic is not None and result.dynamic.task_id == 42
    prompt = llm.calls[0][0].content
    assert "sandbox_behaviour" in prompt and "ransomware_shadowcopy" in prompt
    assert (result.output_dir / "sandbox.json").is_file()


def test_missing_api_key_falls_back_to_offline(sample_path, config, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    config.llm.provider = "anthropic"
    result = AutoYara(config).run(sample_path, save=False)
    assert result.ok and result.best.source == "template"
    assert any("API kaliti" in n for n in result.notes)


# --------------------------------------------------------------------------- HTTP klientlar
class FakeResponse:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.sent = None

    def post(self, url, json=None, headers=None, timeout=None):
        self.sent = {"url": url, "json": json, "headers": headers}
        return self.response


def test_anthropic_client_request_format():
    cfg = LLMConfig(provider="anthropic", api_key="test-key")
    sess = FakeSession(FakeResponse(200, {"content": [{"type": "text", "text": "hello"}], "stop_reason": "end_turn"}))
    client = AnthropicClient(cfg, session=sess)
    assert client.chat("SYS", [Message("user", "hi")]) == "hello"
    assert sess.sent["url"] == "https://api.anthropic.com/v1/messages"
    assert sess.sent["headers"]["x-api-key"] == "test-key"
    assert sess.sent["json"]["system"] == "SYS"
    assert sess.sent["json"]["model"] == cfg.resolved_model()
    assert "temperature" not in sess.sent["json"]


def test_anthropic_client_error():
    cfg = LLMConfig(provider="anthropic", api_key="k")
    sess = FakeSession(FakeResponse(401, {"error": {"message": "invalid x-api-key"}}))
    with pytest.raises(LLMError, match="invalid x-api-key"):
        AnthropicClient(cfg, session=sess).chat("s", [Message("user", "u")])


def test_openai_compatible_client():
    cfg = LLMConfig(provider="openai", api_key="k")
    sess = FakeSession(FakeResponse(200, {"choices": [{"message": {"content": "ok"}}]}))
    client = OpenAICompatibleClient(cfg, session=sess)
    assert client.chat("SYS", [Message("user", "hi")]) == "ok"
    assert sess.sent["url"] == "https://api.openai.com/v1/chat/completions"
    assert sess.sent["json"]["messages"][0] == {"role": "system", "content": "SYS"}
    assert sess.sent["headers"]["authorization"] == "Bearer k"


def test_ollama_client_uses_native_api_with_context_size():
    cfg = LLMConfig(provider="ollama")
    sess = FakeSession(FakeResponse(200, {"message": {"role": "assistant", "content": "ok"}}))
    client = OllamaClient(cfg, session=sess)
    assert client.chat("SYS", [Message("user", "hi")]) == "ok"
    assert sess.sent["url"] == "http://localhost:11434/api/chat"
    body = sess.sent["json"]
    assert body["stream"] is False and body["options"]["num_ctx"] == 16384
    assert body["messages"][0] == {"role": "system", "content": "SYS"}
    assert cfg.resolved_timeout() == 900
    # eski konfiguratsiyadagi OpenAI-mos manzil ham ishlaydi
    old = OllamaClient(LLMConfig(provider="ollama", base_url="http://host:11434/v1"), session=sess)
    assert old.url == "http://host:11434/api/chat"


def test_ollama_missing_model_hint():
    sess = FakeSession(FakeResponse(404, {"error": "model 'x' not found"}))
    with pytest.raises(LLMError, match="ollama pull x"):
        OllamaClient(LLMConfig(provider="ollama", model="x"), session=sess).chat("s", [Message("user", "u")])


def test_llm_timeout_message():
    import requests

    class Slow:
        def post(self, *a, **kw):
            raise requests.ReadTimeout("read timed out")

    with pytest.raises(LLMError, match="900 soniyada javob bermadi"):
        OllamaClient(LLMConfig(provider="ollama"), session=Slow()).chat("s", [Message("user", "u")])


def test_make_client():
    assert make_client(LLMConfig(provider="offline")) is None
    assert isinstance(make_client(LLMConfig(provider="ollama")), OllamaClient)
    with pytest.raises(LLMError):
        make_client(LLMConfig(provider="unknown"))
