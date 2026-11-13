import yara

from autoyara.analysis import StaticAnalyzer
from autoyara.analysis.goodware import GoodwareDB
from autoyara.generation import build_template_rule, select_candidates
from autoyara.generation.candidates import excluded_ranges, is_noise
from autoyara.generation.yarautil import extract_rule_text, parse_string_defs, safe_rule_name, yara_escape


def test_yara_escape_roundtrip():
    value = 'C:\\Users\\x "quoted"\ttab'
    rule = f'rule t {{ strings: $a = "{yara_escape(value)}" condition: $a }}'
    assert yara.compile(source=rule).match(data=b"..." + value.encode() + b"...")


def test_safe_rule_name():
    assert safe_rule_name("AutoYARA", "my-file.v2", "abc") == "AutoYARA_my_file_v2_abc"
    assert safe_rule_name("1bad")[0].isalpha()


def test_extract_rule_from_markdown():
    resp = "Here is the rule:\n```yara\nrule a { condition: true }\n```\nThanks"
    assert extract_rule_text(resp).strip() == "rule a { condition: true }"
    assert extract_rule_text("rule b { condition: false }").startswith("rule b")
    assert extract_rule_text("no rule here") == ""


def test_parse_string_defs():
    rule = r'''
    rule r1 {
      strings:
        $a = "a\"b" ascii wide   // comment
        $h = { 4D 5A ?? 00 }
        $re = /evil[0-9]+\.com/i nocase
      condition: any of them
    }'''
    defs = {d.identifier: d for d in parse_string_defs(rule)}
    assert defs["$a"].kind == "text" and defs["$a"].modifiers == "ascii wide"
    assert defs["$a"].text_value() == 'a"b'
    assert defs["$h"].kind == "hex"
    assert defs["$re"].kind == "regex"


def test_noise_filter():
    assert is_noise("AAAAAAAAAA")
    assert is_noise("hhhhhhaaa^^^^\\XXVVVSSQQPPMV")
    assert not is_noise("TestBot keylogger started")


def test_candidates_rank_iocs_first_and_skip_goodware(sample_path):
    r = StaticAnalyzer().analyze(sample_path)
    db = GoodwareDB(["[TestBot] payload stage 2 loaded"])
    cands = select_candidates(r.strings, db, exclude=excluded_ranges(r.pe))
    values = [c.value for c in cands]
    assert "[TestBot] payload stage 2 loaded" not in values          # goodware'da bor
    assert "kernel32.dll" not in values                               # umumiy satr
    assert not any("cannot be run in DOS mode" in v for v in values)  # PE sarlavhasi
    assert cands[0].strong and cands[0].category in ("pdb", "url", "ip", "ransom")


def test_template_rule_compiles_and_matches(sample_path):
    r = StaticAnalyzer().analyze(sample_path)
    cands = select_candidates(r.strings, exclude=excluded_ranges(r.pe))
    rule = build_template_rule(r, cands)
    compiled = yara.compile(source=rule)
    assert compiled.match(data=r.data)
    assert not compiled.match(data=b"MZ" + b"\x00" * 1000)
    assert r.sha256 in rule and "uint16(0) == 0x5A4D" in rule
    assert "$ep" not in rule   # satrlar bor bo'lsa EP kodi ishlatilmaydi


def test_template_falls_back_to_hash_without_evidence():
    r = StaticAnalyzer().analyze_bytes(b"\x01\x02\x03" * 50, name="blob.bin")
    rule = build_template_rule(r, [])
    assert "hash.sha256" in rule
    assert yara.compile(source=rule).match(data=r.data)
