"""Tests run against a fake Tart, so they work anywhere (no VMs, no macOS)."""
import json
import subprocess
from datetime import timedelta

import pytest

import zero_station as zsm


class FakeTart:
    """Just enough of `tart` for Zero Station: list/get/clone/set/stop/delete/ip."""

    def __init__(self):
        self.vms = {"ubuntu-stig": {"State": "stopped", "OS": "linux"},
                    "my-mac": {"State": "stopped", "OS": "darwin"}}
        self.calls = []
        self.fail_clone = False

    def __call__(self, cmd, timeout=60):
        self.calls.append(cmd)
        op, args = cmd[0], cmd[1:]
        if op == "list":
            rows = [{"Name": n, "Source": "local", "State": v["State"]} for n, v in self.vms.items()]
            rows.append({"Name": "ghcr.io/cirruslabs/ubuntu:latest", "Source": "OCI", "State": "stopped"})
            return json.dumps(rows), "", 0
        if op == "get":
            v = self.vms.get(args[0])
            return (json.dumps({"OS": v["OS"]}), "", 0) if v else ("", "no such VM", 1)
        if op == "clone":
            if self.fail_clone:
                return "", "registry unreachable", 1
            self.vms[args[1]] = {"State": "stopped", "OS": "darwin" if "macos" in args[0] else "linux"}
            return "", "", 0
        if op == "set":
            if "G" in args[args.index("--memory") + 1]:
                return "", "memory must be MB", 1
            return "", "", 0
        if op == "stop":
            if args[0] in self.vms:
                self.vms[args[0]]["State"] = "stopped"
            return "", "", 0
        if op == "delete":
            self.vms.pop(args[0], None)
            return "", "", 0
        if op == "ip":
            return ("192.168.64.7\n", "", 0) if args[0] in self.vms else ("", "", 1)
        return "", f"unexpected {op}", 1


class FakeProc:
    returncode = None

    def __init__(self, cmd, **kw):
        self.cmd = cmd
        FakeProc.last = self
        fake = FakeProc.tart
        fake.vms[cmd[2]]["State"] = "running"

    def poll(self):
        return None

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 0


@pytest.fixture
def fake(monkeypatch, tmp_path):
    t = FakeTart()
    FakeProc.tart = t
    monkeypatch.setattr(zsm, "run_tart", t)
    monkeypatch.setattr(subprocess, "Popen", FakeProc)
    monkeypatch.setattr(zsm.time, "sleep", lambda s: None)
    t.zs = zsm.ZeroStation(str(tmp_path))
    return t


@pytest.fixture
def client(fake, monkeypatch):
    from fastapi.testclient import TestClient
    return TestClient(zsm.build_app(fake.zs))


def test_create_sets_memory_in_mb_and_prefix(fake):
    s = fake.zs.create("default", "roy")
    assert s["vm_name"].startswith("zs-default-")
    set_call = next(c for c in fake.calls if c[0] == "set")
    assert set_call[set_call.index("--memory") + 1] == "4096"
    assert s["state"] == "running"


def test_refuses_to_destroy_vms_it_did_not_create(client, fake):
    r = client.post("/vm/ubuntu-stig/destroy", json={"user": "x"})
    assert r.status_code == 403
    r = client.post("/vm/ubuntu-stig/stop")  # v1.0 route too
    assert r.status_code == 403
    assert "ubuntu-stig" in fake.vms
    assert not any(c[0] == "delete" for c in fake.calls)


def test_create_and_destroy_roundtrip(client, fake):
    r = client.post("/vm/create", json={"template": "web-server", "name": "site"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["vm_name"] == "zs-site"
    assert body["ip"] == "192.168.64.7"
    assert body["ssh"] == "ssh admin@192.168.64.7"
    r = client.post("/vm/zs-site/destroy")
    assert r.json()["status"] == "destroyed"
    assert "zs-site" not in fake.vms
    actions = [b["action"] for b in client.get("/audit").json()["blocks"]]
    assert actions == ["GENESIS", "CREATE", "DESTROY"]


def test_bad_names_rejected(client):
    for bad in ["../etc", "UPPER", "a" * 41, "-lead", "sp ace"]:
        assert client.post("/vm/create", json={"name": bad}).status_code == 400


def test_macos_limit_counts_vms_we_did_not_start(fake):
    fake.vms["my-mac"]["State"] = "running"  # user's own macOS VM
    fake.zs.create("macos", "roy")
    with pytest.raises(zsm.LimitError):
        fake.zs.create("macos", "roy")
    fake.zs.create("default", "roy")  # Linux is unaffected


def test_max_vms(fake, monkeypatch):
    monkeypatch.setattr(zsm, "MAX_VMS", 2)
    fake.zs.create("default", "a")
    fake.zs.create("default", "b")
    with pytest.raises(zsm.LimitError):
        fake.zs.create("default", "c")


def test_failed_clone_cleans_up_and_audits(fake):
    fake.fail_clone = True
    with pytest.raises(zsm.TartError):
        fake.zs.create("default", "roy", name="broken")
    assert fake.zs.sessions.count() == 0
    assert fake.zs.audit.chain[-1].action == "FAIL"


def test_softnet_template_runs_with_softnet(fake):
    fake.zs.create("sandbox", "roy")
    assert "--net-softnet" in FakeProc.last.cmd


def test_ttl_expiry_destroys(fake):
    s = fake.zs.create("default", "roy", ttl_minutes=5)
    fake.zs.sessions.by_vm[s["vm_name"]]["expires"] = zsm.iso(zsm.utcnow() - timedelta(seconds=1))
    fake.zs.reap_expired()
    assert s["vm_name"] not in fake.vms
    assert fake.zs.audit.chain[-1].action == "EXPIRE"


def test_ttl_bounds(fake):
    for bad in (0, zsm.MAX_TTL_MIN + 1):
        with pytest.raises(ValueError):
            fake.zs.create("default", "roy", ttl_minutes=bad)


def test_reconcile_destroys_orphans_and_spares_user_vms(fake, tmp_path):
    fake.vms["zs-left-over"] = {"State": "running", "OS": "linux"}
    fake.zs.sessions.add({"vm_name": "zs-gone", "os": "linux", "state": "running"})
    fake.zs.reconcile()
    assert "zs-left-over" not in fake.vms
    assert "zs-gone" not in fake.zs.sessions.by_vm
    assert {"ubuntu-stig", "my-mac"} <= set(fake.vms)


def test_sessions_survive_restart(fake, tmp_path):
    s = fake.zs.create("default", "roy")
    again = zsm.ZeroStation(str(tmp_path))
    assert s["vm_name"] in again.sessions.by_vm


def test_audit_chain_detects_tampering(fake, tmp_path):
    fake.zs.create("default", "roy")
    assert fake.zs.audit.verify()
    fake.zs.audit.chain[1].user = "mallory"
    assert not fake.zs.audit.verify()
    fake.zs.audit.chain[1].user = "roy"
    fake.zs.audit.chain[0].detail = "edited genesis"
    assert not fake.zs.audit.verify()


def test_token_required_when_set(fake, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(zsm, "TOKEN", "s3cret")
    c = TestClient(zsm.build_app(fake.zs))
    assert c.get("/vms").status_code == 401
    assert c.get("/vms", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert c.get("/vms", headers={"Authorization": "Bearer s3cret"}).status_code == 200
    assert c.get("/?token=s3cret").status_code == 200
    assert c.get("/health").status_code == 200  # health stays open


def test_dashboard_escapes_user_input(client, fake):
    client.post("/vm/create", json={"user": "<script>x</script>"})
    page = client.get("/").text
    assert "<script>x" not in page and "&lt;script&gt;" in page


def test_non_loopback_without_token_refuses(monkeypatch):
    monkeypatch.setattr(zsm, "HOST", "0.0.0.0")
    monkeypatch.setattr(zsm, "TOKEN", "")
    with pytest.raises(SystemExit):
        zsm.serve()
