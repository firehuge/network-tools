import json
import subprocess

from app import reports
from test_service import _setup


def _repo(tmp_path):
    bare = tmp_path / "junk.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    work = tmp_path / "junk"
    subprocess.run(["git", "clone", "-q", str(bare), str(work)], check=True, capture_output=True)
    return bare, work


def test_renew_now_report_git_sink_and_email(svc, tmp_path, monkeypatch):
    bare, work = _repo(tmp_path)
    monkeypatch.setenv("ACR_REPORT_GIT_DIR", str(work)); monkeypatch.setenv("ACR_REPORT_GIT_PUSH", "true")
    monkeypatch.setenv("ACR_SMTP_ENABLED", "true"); monkeypatch.setenv("ACR_SMTP_HOST", "smtp.invalid")
    monkeypatch.setenv("ACR_SMTP_FROM", "acr@example.test"); monkeypatch.setenv("ACR_SMTP_TO", "ops@example.test")
    sent = []
    monkeypatch.setattr(reports, "SENDER", lambda m: sent.append(m) or "captured")
    cid, tid = _setup(svc)
    svc.issue(cid); svc.deploy(tid)
    old = svc.latest_version(cid)
    out = svc.renew_now(targets=[tid], confirm=True, actor="tester")
    rid = out["report"]
    rep = json.loads((svc.cfg.data_dir / "reports" / f"{rid}.json").read_text())
    d = rep["deployments"][0]
    assert rep["result"] == "pass" and d["result"] == "pass" and d["old_serial"] == old["serial"] and d["new_serial"] != d["old_serial"]
    assert d["old_expiry"] and d["new_expiry"] and len(d["new_sha256"]) == 64 and d["ca"] == "lab"
    blob = json.dumps(rep)
    assert "PRIVATE KEY" not in blob and "password" not in blob.lower()
    files = subprocess.run(["git", "-C", str(work), "ls-files"], capture_output=True, text=True).stdout.split()
    y, m, dd = rep["time"][:4], rep["time"][5:7], rep["time"][8:10]
    assert f"acr-reports/reports/{y}/{m}/{dd}/{rid}.md" in files and f"acr-reports/reports/{y}/{m}/{dd}/{rid}.json" in files
    assert f"acr-reports/reports/{y}/{m}/index.md" in files and "acr-reports/hosts/sim1.md" in files
    md = (work / f"acr-reports/reports/{y}/{m}/{dd}/{rid}.md").read_text()
    assert md.startswith("---\nrun_id: ") and "| pass | sim1 |" in md
    assert subprocess.run(["git", "-C", str(bare), "log", "--all", "--oneline"], capture_output=True, text=True).stdout.count("ACR report") == 1
    assert sent and "[ACR] PASS renew-now" in sent[0]["Subject"]


def test_redact():
    pem = "-----BEGIN " + "PRIVATE KEY-----\nAAA\n-----END " + "PRIVATE KEY-----"   # built at runtime: no key-like literal in the repo
    r = reports.redact('login failed password=hunter2 token: abc {"secret": "x1"} ' + pem)
    assert "hunter2" not in r and "abc" not in r and "x1" not in r and "AAA" not in r


def test_smtp_off_by_default(svc, monkeypatch):
    monkeypatch.delenv("ACR_SMTP_ENABLED", raising=False)
    monkeypatch.setattr(reports, "SENDER", lambda m: (_ for _ in ()).throw(AssertionError("must not send")))
    cid, tid = _setup(svc)
    out = svc.run_once()
    assert out["report"]
