"""Chekka holatlar va xavfsizlik bo'yicha regressiya testlari."""

import io
import json
import random

import pytest

from autoyara.analysis import StaticAnalyzer
from autoyara.analysis.strings import ExtractedString
from autoyara.cli import main
from autoyara.config import Config, LLMConfig
from autoyara.generation import select_candidates
from autoyara.llm.client import AnthropicClient, LLMError, Message, OpenAICompatibleClient
from autoyara.pipeline import AutoYara
from autoyara.sandbox import parse_report
from autoyara.validation import RuleValidator
from autoyara.web.app import create_app


# --------------------------------------------------------------------------- tahlil
def test_empty_file_is_rejected(tmp_path):
    p = tmp_path / "empty.bin"
    p.write_bytes(b"")
    with pytest.raises(ValueError, match="bo'sh"):
        StaticAnalyzer().analyze(p)
    assert main(["generate", str(p), "-o", str(tmp_path / "out")]) == 1


def test_random_bytes_do_not_become_candidates():
    junk = [ExtractedString(v, {"ascii"}, category=c)
            for v, c in (("%9uKjY", "format_string"), ("/93]eB.me", "domain"), ("Yc%SR<", "format_string"))]
    real = ExtractedString("update-check.evil-test.xyz", {"ascii"}, category="domain")
    values = [c.value for c in select_candidates(junk + [real])]
    assert values == ["update-check.evil-test.xyz"]


def test_random_data_rule_has_no_junk_strings(tmp_path):
    p = tmp_path / "random.bin"
    p.write_bytes(random.Random(1).randbytes(200_000))
    cfg = Config()
    cfg.output.dir = str(tmp_path / "out")
    result = AutoYara(cfg).run(p, save=False)
    assert result.ok
    assert "hash.sha256(0, filesize)" in result.rule      # tasodifiy "satrlar" o'rniga aniq hash


# --------------------------------------------------------------------------- validator
def test_include_directive_is_blocked(sample_bytes, tmp_path):
    secret = tmp_path / "secret.yar"
    secret.write_text('rule leaked { condition: true }')
    rule = f'include "{secret.as_posix()}"\nrule r {{ condition: true }}'
    res = RuleValidator().validate(rule, sample_bytes)
    assert not res.compiled and not res.ok
    assert "include" in res.errors[0].lower()


def test_sample_copy_in_goodware_dir_is_not_a_false_positive(sample_bytes, goodware_dir):
    (goodware_dir / "copy_of_sample.exe").write_bytes(sample_bytes)
    rule = 'rule r { meta: hash = "x" strings: $a = "TestBot keylogger started" wide ' \
           'condition: uint16(0) == 0x5A4D and $a }'
    res = RuleValidator(goodware_dir=goodware_dir).validate(rule, sample_bytes)
    assert not any(fp["file"].endswith("copy_of_sample.exe") for fp in res.false_positives)


def test_template_prunes_strings_that_cause_false_positives(sample_path, sample_bytes, config, goodware_dir):
    # Toza fayl namunaning bir nechta kuchli satrlarini o'z ichiga oladi
    (goodware_dir / "shared.bin").write_bytes(
        b"MZ" + b"\x00" * 64
        + b"C:\\Users\\dev\\source\\repos\\TestBot\\Release\\TestBot.pdb\x00"
        + b"185.141.27.99:4444\x00Global\\AutoYaraTestMutex_7f3a91\x00"
        + b"cmd.exe /c vssadmin delete shadows /all /quiet\x00")
    config.llm.provider = "offline"
    result = AutoYara(config).run(sample_path, save=False)
    assert result.ok, result.best.validation.feedback()
    assert result.best.validation.goodware_scanned >= 3
    assert "TestBot.pdb" not in result.rule and "vssadmin" not in result.rule


# --------------------------------------------------------------------------- LLM klientlar
class _Resp:
    status_code = 200
    text = "<html>proxy error</html>"

    def json(self):
        raise ValueError("not json")


class _Session:
    def post(self, *a, **kw):
        return _Resp()


@pytest.mark.parametrize("cls,cfg", [
    (AnthropicClient, LLMConfig(provider="anthropic", api_key="k")),
    (OpenAICompatibleClient, LLMConfig(provider="ollama")),
])
def test_llm_non_json_response_is_llm_error(cls, cfg):
    with pytest.raises(LLMError, match="JSON"):
        cls(cfg, session=_Session()).chat("s", [Message("user", "u")])


# --------------------------------------------------------------------------- konfiguratsiya
@pytest.mark.parametrize("text,msg", [
    ('[validation]\ngoodware-dir = "C:/x"\n', "noma'lum sozlama 'validation.goodware-dir'"),
    ('[llm]\nmax_attempts = "3"\n', "butun son"),
    ('[cuckoo]\nenabled = "yes"\n', "true/false"),
    ('[llm]\ntemperature = "hot"\n', "son"),
    ('llm = 5\n', "bo'lim"),
    ('[llm\n', "TOML"),
])
def test_config_errors_are_reported(tmp_path, text, msg):
    p = tmp_path / "autoyara.toml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=msg):
        Config.load(p)


def test_config_valid_values(tmp_path):
    p = tmp_path / "autoyara.toml"
    p.write_text('[llm]\ntemperature = 0\nmax_attempts = 5\n[cuckoo]\nenabled = true\n', encoding="utf-8")
    cfg = Config.load(p)
    assert cfg.llm.temperature == 0.0 and cfg.llm.max_attempts == 5 and cfg.cuckoo.enabled


def test_example_config_loads():
    from pathlib import Path

    from autoyara.cli import EXAMPLE_CONFIG

    example = Path(__file__).parent.parent / "examples" / "autoyara.toml.example"
    Config.load(example)                       # xatosiz yuklanishi kerak
    assert example.read_text(encoding="utf-8").strip() == EXAMPLE_CONFIG.strip()


def test_missing_autoyara_config_env(monkeypatch, tmp_path):
    monkeypatch.setenv("AUTOYARA_CONFIG", str(tmp_path / "nope.toml"))
    with pytest.raises(FileNotFoundError):
        Config.load()


# --------------------------------------------------------------------------- sandbox
def test_noise_domain_matching_is_exact():
    rep = parse_report({"network": {"domains": [
        {"domain": "notmicrosoft.com"}, {"domain": "a.b.microsoft.com"}, {"domain": "microsoft.com"},
    ]}})
    assert rep.domains == ["notmicrosoft.com"]


# --------------------------------------------------------------------------- veb
def test_web_blocks_cross_origin_post(config, sample_bytes):
    client = create_app(config).test_client()
    resp = client.post("/generate", data={"sample": (io.BytesIO(sample_bytes), "a.exe")},
                       content_type="multipart/form-data", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403


def test_web_sample_named_like_report_file(config, sample_bytes, cuckoo_report_path):
    client = create_app(config).test_client()
    resp = client.post("/generate", data={
        "sample": (io.BytesIO(sample_bytes), "sandbox_report.json"),
        "sandbox_report": (io.BytesIO(cuckoo_report_path.read_bytes()), "report.json"),
        "provider": "offline",
    }, content_type="multipart/form-data", headers={"Origin": "http://localhost"})
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200 and "YAROQLI" in html
    assert "Dinamik tahlil" in html


def test_web_empty_file_is_400(config):
    client = create_app(config).test_client()
    resp = client.post("/generate", data={"sample": (io.BytesIO(b""), "empty.bin")},
                       content_type="multipart/form-data")
    assert resp.status_code == 400 and "bo&#39;sh" in resp.get_data(as_text=True)


def test_generation_json_is_valid(sample_path, config):
    result = AutoYara(config).run(sample_path)
    data = json.loads((result.output_dir / "generation.json").read_text(encoding="utf-8"))
    assert data["ok"] is True and data["attempts"]


# --------------------------------------------------------------------------- nomzodlar sifati
def test_custom_modules_beat_crt_and_system_imports():
    from autoyara.analysis.goodware import is_common_string

    for crt in ("- not enough space for thread data", "abnormal program termination", "DOMAIN error",
                "__MSVCRT_HEAP_SELECT", "R6016- not enough space for thread data"):
        assert is_common_string(crt), crt
    pe_info = {"imports": {"kernel32.dll": ["GetStartupInfoA"], "dll1.dll": ["DLL1Print"]}}
    strings = [ExtractedString(v, {"ascii"}) for v in
               ("GetStartupInfoA", "DLL1Print", "DLL3.dll", "kernel32.dll", "- unable to initialize heap")]
    cands = {c.value: c.category for c in select_candidates(strings, pe_info=pe_info)}
    assert cands == {"DLL1Print": "custom_module", "DLL3.dll": "custom_module"}


# --------------------------------------------------------------------------- kuchsiz shart
def test_weak_standalone_string_is_rejected(sample_bytes):
    rule = ('rule w { meta: hash = "x" strings: '
            '$x1 = "http://update-check.evil-test.xyz/gate.php?id=%s&os=%s" ascii '
            '$x2 = "TestBot" ascii '
            'condition: uint16(0) == 0x5A4D and filesize < 64KB and ($x1 or $x2) }')
    res = RuleValidator().validate(rule, sample_bytes)
    assert res.compiled and res.matches_sample and not res.ok
    assert res.weak_standalone == ["$x2 (TestBot)"]
    assert "WEAK CONDITION" in res.feedback()


def test_short_strings_required_together_are_fine(sample_bytes):
    rule = ('rule s { meta: hash = "x" strings: $s1 = "TestBot" ascii $s2 = "TestBot keylogger started" wide '
            'condition: uint16(0) == 0x5A4D and filesize < 64KB and all of them }')
    res = RuleValidator().validate(rule, sample_bytes)
    assert res.ok, res.feedback()
    assert res.weak_standalone == []


def test_weak_check_ignores_condition_without_strings(sample_bytes):
    rule = 'rule h { meta: hash = "x" strings: $a = "TestBot" condition: uint16(0) == 0x5A4D or $a }'
    assert RuleValidator().validate(rule, sample_bytes).weak_standalone == []


def test_is_weak_standalone():
    from autoyara.generation.yarautil import is_weak_standalone

    for weak in ("DLL1.dll", "DLL2ReturnJ", "notepad.pdb", "TestBot"):
        assert is_weak_standalone(weak), weak
    for strong in ("malwareanalysisbook.com", "185.141.27.99", "10.0.0.1:4444",
                   r"Global\AutoYaraTestMutex_7f3a91", "TestBot keylogger started"):
        assert not is_weak_standalone(strong), strong


def test_one_line_rule_sections_are_parsed(sample_bytes):
    from autoyara.generation.yarautil import parse_string_defs, section_text

    rule = ('rule o { meta: description = "strings: not a section" hash = "x" '
            'strings: $a = "TestBot" ascii $b = "NOT_IN_SAMPLE_123" condition: any of them }')
    assert [d.identifier for d in parse_string_defs(rule)] == ["$a", "$b"]
    assert section_text(rule, "condition").strip() == "any of them"
    res = RuleValidator().validate(rule, sample_bytes)
    assert res.ungrounded == ["o:$b"]                       # grounding bir qatorli qoidada ham ishlaydi
    assert not any("no meta" in w for w in res.warnings)


# --------------------------------------------------------------------------- modul maydonlari / import
from autoyara.generation.yarautil import add_missing_imports, module_references  # noqa: E402
from autoyara.validation.validator import unknown_module_fields  # noqa: E402

_PE_RULE = '''rule t {
    strings: $a = "pe.fake inside string" ascii
    condition: pe.number_of_sections == 3 and pe.imports("kernel32.dll") and $a
}'''


def test_missing_pe_import_is_added_once():
    fixed, added = add_missing_imports(_PE_RULE)
    assert added == ["pe"] and fixed.startswith('import "pe"\n')
    again, added2 = add_missing_imports(fixed)
    assert again == fixed and added2 == []


def test_module_refs_ignore_string_literals_and_meta():
    rule = 'rule t { meta: d = "x.pe.y" condition: math.entropy(0, filesize) > 7 and "pe.a" == "pe.a" }'
    assert module_references(rule) == [("math", "entropy")]


def test_all_unknown_pe_fields_reported_at_once():
    rule = ('import "pe"\nrule t { condition: pe.import_count > 10 and '
            'pe.entry_point_pattern == "55" and pe.number_of_sections == 3 and pe.imphash() == "x" }')
    assert unknown_module_fields(rule) == ["pe.import_count", "pe.entry_point_pattern"]
    res = RuleValidator().validate(rule, b"MZ" + b"\0" * 100)
    assert not res.compiled and len(res.errors) == 1
    assert "pe.import_count" in res.errors[0] and "pe.entry_point_pattern" in res.errors[0]


def test_llm_rule_without_import_gets_fixed_in_pipeline(tmp_path, monkeypatch):
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"MZ" + b"\0" * 64 + b"http://evil-c2-server.example/gate.php" + b"\0" * 64)
    reply = ('```yara\nrule AutoYARA_x {\n meta:\n  hash = "h"\n strings:\n'
             '  $x1 = "http://evil-c2-server.example/gate.php" ascii\n'
             ' condition:\n  uint16(0) == 0x5A4D and filesize < 1KB and $x1 and not pe.is_dll()\n}\n```')

    class Fake:
        name = "fake"

        def chat(self, system, messages):
            return reply

    monkeypatch.setattr("autoyara.pipeline.make_client", lambda cfg: Fake())
    cfg = Config()
    cfg.llm.provider = "openai"
    cfg.llm.api_key = "k"
    result = AutoYara(cfg).run(sample, save=False)
    first = result.attempts[0]
    assert first.rule.startswith('import "pe"') and first.validation.compiled


# --------------------------------------------------------------------------- mexanik avtotuzatish
from autoyara.generation.autofix import autofix_rule  # noqa: E402


def test_autofix_function_parens_and_bool_compare():
    rule = ('rule t {\n meta: d = "pe.is_dll == false"\n strings: $a = "abcdefgh"\n'
            ' condition: pe.is_dll == false and pe.is_32bit() == true and pe.imphash == "x" and $a\n}')
    fixed, notes = autofix_rule(rule)
    assert 'import "pe"' in fixed
    assert "not pe.is_dll() and pe.is_32bit() and pe.imphash() == \"x\"" in fixed
    assert 'd = "pe.is_dll == false"' in fixed           # meta matniga tegilmaydi
    assert len(notes) == 3
    import yara
    yara.compile(source=fixed)
    assert autofix_rule(fixed) == (fixed, [])          # idempotent


def test_autofix_leaves_arrays_and_arg_functions():
    rule = 'import "pe"\nrule t { condition: pe.sections[0].name == ".text" and pe.imports("k.dll") }'
    assert autofix_rule(rule) == (rule, [])


def test_wrong_usage_error_gets_hint_for_llm():
    res = RuleValidator().validate('import "pe"\nrule t { condition: pe.sections == 1 }', b"MZ")
    assert "need parentheses" in res.errors[0] and "pe.sections[0].name" in res.errors[0]


# --------------------------------------------------------------------------- mo'rt shart
def test_brittle_and_chain_is_flagged_but_or_is_not():
    sample = (b"MZ" + b"\0" * 64 + b"malwareanalysisbook.com\0DLL1Print\0DLL2Print\0DLL3Print\0"
              b"DLL1.dll\0NetScheduleJobAdd\0" + b"\0" * 64)
    head = ('rule t { meta: hash = "h" strings: $x1 = "malwareanalysisbook.com" $s1 = "DLL1Print" '
            '$s2 = "DLL2Print" $s3 = "DLL3Print" $s4 = "DLL1.dll" $s5 = "NetScheduleJobAdd" condition: '
            'uint16(0) == 0x5A4D and ')
    v = RuleValidator().validate(head + "$x1 and 3 of ($s1,$s2,$s3,$s4) and $s5 }", sample)
    assert v.ok and set(v.brittle) == {"$x1", "$s5"}
    assert any("BRITTLE" in w for w in v.warnings)
    v2 = RuleValidator().validate(head + "(any of ($x*) or 3 of ($s*)) }", sample)
    assert v2.ok and not v2.brittle


def test_brittle_valid_rule_gets_one_improvement_round(tmp_path, monkeypatch):
    sample = tmp_path / "s.bin"
    body = b"http://evil-c2-server.example/gate.php\0Some unique message here\0Another unique marker x\0"
    sample.write_bytes(b"MZ" + b"\0" * 64 + body + b"\0" * 64)
    strings = ('  $x1 = "http://evil-c2-server.example/gate.php"\n  $x2 = "Some unique message here"\n'
               '  $x3 = "Another unique marker x"\n')
    rule = '```yara\nrule AutoYARA_x {{\n meta:\n  hash = "h"\n strings:\n{s} condition:\n  uint16(0) == 0x5A4D and {c}\n}}\n```'
    replies = [rule.format(s=strings, c="all of them"), rule.format(s=strings, c="any of them")]

    class Fake:
        name = "fake"

        def chat(self, system, messages):
            return replies.pop(0)

    monkeypatch.setattr("autoyara.pipeline.make_client", lambda cfg: Fake())
    cfg = Config()
    cfg.llm.provider = "openai"
    cfg.llm.api_key = "k"
    result = AutoYara(cfg).run(sample, save=False)
    assert len(result.attempts) == 2 and result.attempts[0].validation.brittle
    assert result.best.number == 2 and not result.best.validation.brittle


# --------------------------------------------------------------------------- goodware tanlovi
def test_goodware_selection_spans_whole_tree(tmp_path):
    from autoyara.analysis.goodware import select_files
    for name in ["Zeta.dll", "alpha.dll", "beta.dll", "netapi32.dll", "zz.dll"]:
        (tmp_path / name).write_bytes(b"MZ1")
    sub = tmp_path / "sub"
    sub.mkdir()
    for i in range(5):
        (sub / f"f{i}.dll").write_bytes(b"MZ2")
    (tmp_path / "empty.dll").write_bytes(b"")
    picked, total = select_files(tmp_path, max_files=4)
    assert total == 10 and len(picked) == 4
    names = [p.name for p in picked]
    assert names[0] == "alpha.dll"                       # katta-kichik harf farqlanmaydi
    assert any(p.parent == sub for p in picked)          # ichki papka ham qamrab olingan
    assert select_files(tmp_path, max_files=100)[0] == select_files(tmp_path, max_files=100)[0]
