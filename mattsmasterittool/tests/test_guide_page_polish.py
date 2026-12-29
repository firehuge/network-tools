"""Installer help and executive budget regressions."""
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def header(text):
    out = []
    for line in text.splitlines()[1:]:
        if not line.startswith("#"):
            break
        out.append(line + "\n")
    return "".join(out)


@pytest.mark.parametrize("script", [
    "install/server/install.sh",
    "install/hardened-install.sh",
    "install/container/install-container.sh",
])
def test_installer_help_prints_only_the_comment_header(script, tmp_path):
    env = {"PATH": os.environ.get("PATH", ""), "LANG": "C", "HOME": str(tmp_path)}
    path = ROOT / script
    text = path.read_text(encoding="utf-8")
    expected = header(text)
    assert expected

    def run(p, option):
        r = subprocess.run(["bash", str(p), option], cwd=str(ROOT), env=env,
                           capture_output=True, text=True, timeout=30, check=False)
        assert r.returncode == 0, r.stderr
        return r.stdout

    assert run(path, "--help") == expected
    assert run(path, "-h") == expected

    # Adding or removing header lines must change the help output accordingly.
    lines = text.splitlines(keepends=True)
    n = len(expected.splitlines())
    added = [lines[0], "# Additional help line\n", *lines[1:]]
    removed = [lines[0], *lines[2:n], *lines[n + 1:]]
    for changed in (added, removed):
        copy = tmp_path / "installer.sh"
        copy.write_text("".join(changed), encoding="utf-8")
        assert run(copy, "--help") == header("".join(changed))


def test_deployment_installer_passes_help_through():
    r = subprocess.run(["bash", str(ROOT / "deploy/install.sh"), "--help"], cwd=str(ROOT),
                       capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 0
    assert r.stdout == header((ROOT / "install/server/install.sh").read_text(encoding="utf-8"))


def test_executive_budget_uses_rollup_and_respects_organization():
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import ex, now
    from app.p4 import execdash

    with TestClient(app):
        pass
    tag = uuid.uuid4().hex[:8]
    org_a = ex("INSERT INTO orgs(name, ts) VALUES(?, ?)", ("Demo budget A " + tag, now()))
    org_b = ex("INSERT INTO orgs(name, ts) VALUES(?, ?)", ("Demo budget B " + tag, now()))
    org_empty = ex("INSERT INTO orgs(name, ts) VALUES(?, ?)", ("Demo budget C " + tag, now()))
    a = ex("INSERT INTO fin_budget_lines(fy,category,amount,org_id) VALUES(2026,'Hardware',1000,?)", (org_a,))
    ex("INSERT INTO fin_budget_lines(fy,category,amount,org_id) VALUES(2026,'Software',500,?)", (org_a,))
    ex("INSERT INTO fin_budget_lines(fy,category,amount,org_id) VALUES(2026,'Network',9000,?)", (org_b,))
    ex("INSERT INTO fin_requests(org_id,number,title,status,total_est,budget_line_id) VALUES(?,?,?,'Approved',100,?)",
       (org_a, "PR-A-" + tag, "Demo approved request", a))
    req = ex("INSERT INTO fin_requests(org_id,number,title,status,total_est,budget_line_id) VALUES(?,?,?,'Ordered',350,?)",
             (org_a, "PR-B-" + tag, "Demo ordered request", a))
    order = ex("INSERT INTO fin_orders(org_id,po_number,request_id,total) VALUES(?,?,?,350)",
               (org_a, "PO-" + tag, req))
    ex("INSERT INTO fin_invoices(org_id,order_id,invoice_no,amount) VALUES(?,?,?,200)",
       (org_a, order, "INV-" + tag))

    expected = {"planned": 1500.0, "committed": 250.0, "actual": 200.0, "remaining": 1050.0, "line_count": 2}
    assert execdash.compute_exec_summary(org_id=org_a)["budget"] == expected
    assert execdash.compute_exec_summary(allowed_orgs={org_a})["budget"] == expected
    assert execdash.compute_exec_summary(org_id=org_b)["budget"] == {
        "planned": 9000.0, "committed": 0.0, "actual": 0.0, "remaining": 9000.0, "line_count": 1}
    assert execdash.compute_exec_summary(org_id=org_empty)["budget"] == {
        "planned": 0.0, "committed": 0.0, "actual": 0.0, "remaining": 0.0, "line_count": 0}
    total = execdash.compute_exec_summary()["budget"]
    assert total["planned"] >= 10500.0
    assert total["remaining"] == round(total["planned"] - total["committed"] - total["actual"], 2)
