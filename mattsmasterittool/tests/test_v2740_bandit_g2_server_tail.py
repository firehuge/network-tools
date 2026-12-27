"""v2740 GA Gate G2: Bandit Medium cleanup across 27 Server/Compliance/Platform tail files (32 -> 0)."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    "app/compliance/cmmc_evidence.py",
    "app/compliance/control_artifacts.py",
    "app/compliance/cstatus.py",
    "app/compliance/linux_evidence.py",
    "app/p4/agentupdate.py",
    "app/p4/assetprop.py",
    "app/p4/catfulfill.py",
    "app/p4/cisrollup.py",
    "app/p4/cmmcprog.py",
    "app/p4/crosswalks.py",
    "app/p4/ctrlclass.py",
    "app/p4/exposure.py",
    "app/p4/fim.py",
    "app/p4/itsmpolish.py",
    "app/p4/jirapd.py",
    "app/p4/linuxremed.py",
    "app/p4/logretention.py",
    "app/p4/noc.py",
    "app/p4/opsloop.py",
    "app/p4/passkeys.py",
    "app/p4/portal.py",
    "app/p4/pwpolicy.py",
    "app/p4/rbac.py",
    "app/p4/repsched.py",
    "app/p4/sso.py",
    "app/p4/useradmin.py",
    "app/sshpin.py",
]


def test_v2740_zero_nosec_and_zero_bandit_med_high():
    for rel in TARGETS:
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert "nosec" not in src.lower(), f"forbidden nosec in {rel}"
    bandit_bin = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if bandit_bin.exists():
        proc = subprocess.run(
            [str(bandit_bin), "-q", "-ll", "-f", "json", *TARGETS],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        data = json.loads(proc.stdout or "{}")
        results = data.get("results", [])
        assert results == [], f"Bandit findings remain: {results}"


def test_v2740_functional_tail_imports_and_queries(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "v2740.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    sys.path.insert(0, str(ROOT))

    import app.db as db
    db.init()
    from app import sshpin
    from app.compliance import cmmc_evidence, control_artifacts, cstatus, linux_evidence
    from app.p4 import (
        agentupdate, assetprop, catfulfill, cisrollup, cmmcprog, crosswalks,
        ctrlclass, exposure, fim, itsmpolish, jirapd, linuxremed, logretention,
        noc, opsloop, passkeys, portal, pwpolicy, rbac, repsched, sso, useradmin,
    )

    assert sshpin.legacy_opt_in("192.0.2.40") is False
    assert isinstance(cmmc_evidence.suggest(1, db.q, lambda r: "pass"), dict)
    assert isinstance(control_artifacts.latest_results(1, ["linux"]), list)
    assert cstatus.sync_auto([999999]) == 0
    assert isinstance(itsmpolish.change_notes_for(1, staff=False), list)
    assert itsmpolish.group_unassigned_count({"group_list": ["Server"], "role": "admin"}) == 0
    assert isinstance(linuxremed._rows(), list)
    assert isinstance(passkeys.keys_of(1, active_only=True), list)
    assert portal is not None
    assert all(m is not None for m in (
        linux_evidence, agentupdate, assetprop, catfulfill, cisrollup, cmmcprog,
        crosswalks, ctrlclass, exposure, fim, jirapd, logretention, noc, opsloop,
        pwpolicy, rbac, repsched, sso, useradmin,
    ))
