import io

from autoyara.cli import main
from autoyara.web.app import create_app


def test_cli_analyze(sample_path, capsys):
    assert main(["analyze", str(sample_path)]) == 0
    assert "IOC [mutex]" in capsys.readouterr().out


def test_cli_generate_and_validate(sample_path, tmp_path, goodware_dir, capsys):
    out = tmp_path / "out"
    code = main(["generate", str(sample_path), "--provider", "offline", "-o", str(out),
                 "--goodware-dir", str(goodware_dir)])
    assert code == 0
    rule_text = capsys.readouterr().out
    assert "rule AutoYARA_fake_malware_" in rule_text
    rules = list(out.rglob("*.yar"))
    assert len(rules) == 1
    assert main(["validate", str(rules[0]), str(sample_path), "--goodware-dir", str(goodware_dir)]) == 0


def test_cli_prompt(sample_path, capsys):
    assert main(["prompt", str(sample_path)]) == 0
    out = capsys.readouterr().out
    assert "===== SYSTEM =====" in out and "<sample_data>" in out


def test_cli_cuckoo_parse(cuckoo_report_path, capsys):
    assert main(["cuckoo", "parse", str(cuckoo_report_path)]) == 0
    assert "AutoYaraTestMutex" in capsys.readouterr().out


def test_cli_init(tmp_path):
    p = tmp_path / "autoyara.toml"
    assert main(["init", str(p)]) == 0 and p.is_file()
    assert main(["init", str(p)]) == 1          # ustiga yozmaydi
    assert main(["-c", str(p), "analyze", str(p)]) == 0


def test_web_generate_and_download(config, sample_bytes):
    app = create_app(config)
    client = app.test_client()
    assert client.get("/").status_code == 200
    resp = client.post("/generate", data={
        "sample": (io.BytesIO(sample_bytes), "fake_malware.exe"), "provider": "offline",
    }, content_type="multipart/form-data")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200 and "YAROQLI" in html and "rule AutoYARA_fake_malware_" in html
    import re
    link = re.search(r'href="(/download/[0-9a-f]{16}/[A-Za-z0-9_]+\.yar)"', html).group(1)
    dl = client.get(link)
    assert dl.status_code == 200 and b"rule AutoYARA_" in dl.data


def test_web_rejects_path_traversal(config):
    client = create_app(config).test_client()
    assert client.get("/download/..%2F..%2Fetc/passwd").status_code == 404
    assert client.get("/download/0123456789abcdef/..%2Fsecret.txt").status_code == 404


def test_web_requires_file(config):
    resp = create_app(config).test_client().post("/generate", data={}, content_type="multipart/form-data")
    assert resp.status_code == 400
