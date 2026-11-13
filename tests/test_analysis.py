from autoyara.analysis import StaticAnalyzer
from autoyara.analysis.goodware import GoodwareDB, is_common_string
from autoyara.analysis.strings import classify_string, clean_ioc, extract_strings
from autoyara.config import Config


def test_static_analysis_of_fake_pe(sample_path):
    r = StaticAnalyzer().analyze(sample_path)
    assert r.file_type.kind == "pe"
    assert r.pe is not None and r.pe["machine"] == "i386"
    assert r.pe["headers_size"] == 0x200
    assert "http://update-check.evil-test.xyz/gate.php?id=%s&os=%s" in r.iocs["url"]
    assert "Global\\AutoYaraTestMutex_7f3a91" in r.iocs["mutex"]
    assert "185.141.27.99:4444" in r.iocs["ip"]
    assert any("encrypted" in v for v in r.iocs["ransom"])
    assert len(r.sha256) == 64


def test_wide_and_ascii_strings_are_detected(sample_bytes):
    strings = {s.value: s for s in extract_strings(sample_bytes)}
    assert strings["TestBot keylogger started"].encodings == {"wide"}
    assert strings["Global\\AutoYaraTestMutex_7f3a91"].encodings == {"ascii"}


def test_url_ioc_is_extracted_from_longer_line():
    cat, _ = classify_string("GET http://evil-c2.xyz/gate.php HTTP/1.1")
    assert cat == "url"
    assert clean_ioc(cat, "GET http://evil-c2.xyz/gate.php HTTP/1.1") == "http://evil-c2.xyz/gate.php"


def test_certificate_urls_are_not_iocs():
    cat, _ = classify_string("http://ocsp.digicert.com0A")
    assert cat != "url"


def test_common_strings():
    for s in (".CRT$XCAA", "_initialize_onexit_table", "OriginalFilename", "VCRUNTIME140.dll",
              "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1"):
        assert is_common_string(s), s
    assert not is_common_string("Global\\AutoYaraTestMutex_7f3a91")


def test_goodware_db_roundtrip(tmp_path, goodware_dir):
    db = GoodwareDB.build(goodware_dir)
    assert db.files == 3 and "Hello from a clean program" in db
    path = db.save(tmp_path / "gw.json.gz")
    assert "Hello from a clean program" in GoodwareDB.load(path)


def test_config_loading(tmp_path):
    p = tmp_path / "autoyara.toml"
    p.write_text('[llm]\nprovider = "ollama"\nmax_attempts = 5\n[cuckoo]\nflavor = "cape"\n', encoding="utf-8")
    cfg = Config.load(p)
    assert cfg.llm.provider == "ollama" and cfg.llm.max_attempts == 5
    assert cfg.llm.resolved_base_url() == "http://localhost:11434"
    assert cfg.cuckoo.flavor == "cape"
