from autoyara.validation import RuleValidator

GOOD_RULE = r'''
rule good {
  meta:
    description = "test" author = "t" hash = "x"
  strings:
    $x1 = "Global\\AutoYaraTestMutex_7f3a91" ascii
    $x2 = "TestBot keylogger started" wide
  condition:
    uint16(0) == 0x5A4D and filesize < 64KB and all of them
}
'''


def test_good_rule_passes(sample_bytes, goodware_dir):
    res = RuleValidator(goodware_dir=goodware_dir).validate(GOOD_RULE, sample_bytes)
    assert res.ok, res.feedback()
    assert res.goodware_scanned == 3 and res.quality >= 80


def test_syntax_error_is_reported(sample_bytes):
    res = RuleValidator().validate("rule bad { condition: foo }", sample_bytes)
    assert not res.compiled and not res.ok
    assert "syntax" in res.errors[0].lower()


def test_hallucinated_string_is_detected(sample_bytes):
    rule = 'rule h { strings: $a = "TestBot" $b = "NOT_IN_SAMPLE_123" condition: any of them }'
    res = RuleValidator().validate(rule, sample_bytes)
    assert res.compiled and res.matches_sample
    assert res.ungrounded == ["h:$b"]
    assert not res.ok


def test_wrong_encoding_is_detected(sample_bytes):
    # satr namunada faqat "wide" ko'rinishida — "ascii" bilan topilmaydi
    rule = 'rule e { strings: $a = "TestBot keylogger started" ascii $b = "TestBot" condition: any of them }'
    res = RuleValidator().validate(rule, sample_bytes)
    assert res.ungrounded == ["e:$a"]


def test_rule_not_matching_sample(sample_bytes):
    rule = 'rule n { strings: $a = "TestBot" condition: $a and filesize > 10MB }'
    res = RuleValidator().validate(rule, sample_bytes)
    assert res.compiled and not res.matches_sample and not res.ok


def test_false_positive_is_detected(sample_bytes, goodware_dir):
    rule = 'rule fp { strings: $a = "GetProcAddress" condition: uint16(0) == 0x5A4D and $a }'
    res = RuleValidator(goodware_dir=goodware_dir).validate(rule, sample_bytes)
    assert res.matches_sample
    assert len(res.false_positives) == 1 and res.false_positives[0]["file"].endswith("clean.exe")
    assert not res.ok
    assert "FALSE POSITIVE" in res.feedback()


def test_lint_warnings(sample_bytes):
    rule = 'rule l { strings: $a = "Tes" condition: $a }'
    res = RuleValidator().validate(rule, sample_bytes)
    text = " ".join(res.warnings)
    assert "meta" in text and "short" in text and "file type" in text
