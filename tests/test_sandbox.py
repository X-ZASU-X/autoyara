import json

import pytest

from autoyara.config import CuckooConfig
from autoyara.sandbox import CuckooClient, SandboxError, deploy_rule, load_report_file, parse_report


def test_parse_cuckoo_report(cuckoo_report_path):
    rep = load_report_file(cuckoo_report_path)
    assert rep.task_id == 42 and rep.score == 8.4
    assert "Global\\AutoYaraTestMutex_7f3a91" in rep.mutexes
    assert rep.domains == ["update-check.evil-test.xyz"]          # msftconnecttest - shovqin
    assert rep.hosts == ["185.141.27.99"]                          # 8.8.8.8 - shovqin
    assert rep.http[0].startswith("http://update-check.evil-test.xyz/gate.php")
    assert "TestBot/1.0" in rep.user_agents[0]
    assert {s["name"] for s in rep.signatures} >= {"ransomware_shadowcopy"}
    assert rep.dropped[0]["name"] == "config.dat"
    d = rep.to_prompt_dict()
    assert "task_id" not in d and "files_deleted" not in d


def test_parse_cape_report():
    data = {"data": {
        "info": {"id": 7}, "malscore": 9.1, "detections": [{"family": "TestBot"}],
        "behavior": {"summary": {"mutexes": ["M1"], "write_keys": ["HKCU\\Run\\x"], "executed_commands": ["cmd"]}},
        "network": {"hosts": [{"ip": "1.2.3.4"}], "domains": [], "http": []},
    }}
    rep = parse_report(data)
    assert rep.source == "cape" and rep.task_id == 7 and rep.score == 9.1
    assert rep.family == ["TestBot"] and rep.mutexes == ["M1"] and rep.hosts == ["1.2.3.4"]


class FakeResp:
    def __init__(self, payload, status=200):
        self.status_code = status
        self.payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self.payload


class FakeSession:
    """Cuckoo REST API'ni taqlid qiladi."""

    def __init__(self, routes):
        self.routes = routes
        self.headers = {}
        self.verify = True
        self.calls = []

    def request(self, method, url, timeout=None, **kw):
        self.calls.append((method, url))
        for suffix, resp in self.routes.items():
            if url.endswith(suffix):
                return resp.pop(0) if isinstance(resp, list) else resp
        return FakeResp({"error": "not found"}, 404)


def test_cuckoo_client_full_flow(sample_path, cuckoo_report_path):
    report = json.loads(cuckoo_report_path.read_text(encoding="utf-8"))
    sess = FakeSession({
        "/tasks/create/file": FakeResp({"task_id": 42}),
        "/tasks/view/42": [FakeResp({"task": {"status": "running"}}), FakeResp({"task": {"status": "reported"}})],
        "/tasks/report/42": FakeResp(report),
    })
    cfg = CuckooConfig(url="http://sandbox:8090", api_token="secret", poll_interval=0)
    client = CuckooClient(cfg, session=sess)
    assert sess.headers["Authorization"] == "Bearer secret"
    task = client.submit(sample_path)
    client.wait(task, sleep=lambda _s: None)
    rep = parse_report(client.report(task))
    assert task == 42 and rep.mutexes
    assert ("POST", "http://sandbox:8090/tasks/create/file") in sess.calls


def test_cape_client_uses_apiv2(sample_path):
    sess = FakeSession({
        "/apiv2/tasks/create/file/": FakeResp({"error": False, "data": {"task_ids": [5]}}),
        "/apiv2/tasks/status/5/": FakeResp({"error": False, "data": "reported"}),
    })
    client = CuckooClient(CuckooConfig(url="http://cape:8000", flavor="cape", api_token="t"), session=sess)
    assert sess.headers["Authorization"] == "Token t"
    assert client.submit(sample_path) == 5
    assert client.status(5) == "reported"


def test_failed_analysis_raises(sample_path):
    sess = FakeSession({"/tasks/view/1": FakeResp({"task": {"status": "failed_analysis"}})})
    with pytest.raises(SandboxError, match="failed_analysis"):
        CuckooClient(CuckooConfig(), session=sess).wait(1, sleep=lambda _s: None)


def test_unauthorized(sample_path):
    sess = FakeSession({"/tasks/create/file": FakeResp({}, 401)})
    with pytest.raises(SandboxError, match="401"):
        CuckooClient(CuckooConfig(), session=sess).submit(sample_path)


def test_deploy_rule(tmp_path):
    rule = tmp_path / "r.yar"
    rule.write_text("rule r { condition: true }")
    root = tmp_path / "cuckoo_cwd"
    root.mkdir()
    dst = deploy_rule(rule, CuckooConfig(deploy_root=str(root)))
    assert dst == root / "yara" / "binaries" / "r.yar" and dst.is_file()
    dst2 = deploy_rule(rule, CuckooConfig(deploy_root=str(root), flavor="cape"))
    assert dst2 == root / "data" / "yara" / "binaries" / "r.yar"
    with pytest.raises(SandboxError):
        deploy_rule(rule, CuckooConfig(deploy_root=str(tmp_path / "missing")))
