"""v2720 GA Gate G2: Bandit Medium cleanup across 9 Server/Compliance/DCIM files (29 -> 0)."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    "app/p4/catfulfill_server.py",
    "app/p4/auditview.py",
    "app/compliance/devicecomp.py",
    "app/compliance/cischecks.py",
    "app/p4/alertdedup.py",
    "app/p4/auditlog.py",
    "app/p4/cmdbsync.py",
    "app/p4/dcim.py",
    "app/p4/profiles.py",
]


def test_v2720_zero_nosec_and_zero_bandit_med_high():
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


def test_v2720_functional_imports_and_queries(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "v2720.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    sys.path.insert(0, str(ROOT))

    import app.db as db
    db.init()
    from app.p4 import alertdedup, auditlog, catfulfill_server, cmdbsync, dcim, profiles
    from app.compliance import cischecks, devicecomp

    # 1. alertdedup.collapse runs cleanly with json_each static SQL
    removed, groups, per = alertdedup.collapse()
    assert removed == 0 and isinstance(per, dict)

    # 2. auditlog chain seal & verify run cleanly with explicit static columns
    sealed = auditlog.seal()
    assert isinstance(sealed, int)
    ver = auditlog.verify()
    assert ver.get("ok") is True

    # 3. cmdbsync set_field allowlist static SQL map works
    aid = db.ex("INSERT INTO assets(name, ip, type) VALUES('srv-v2720', '192.0.2.20', 'server')")
    st, old = cmdbsync.set_field(aid, "model", "PowerEdge R750", "v2720-test", overwrite=True)
    assert st == "changed"
    row = db.q("SELECT model FROM assets WHERE id=?", (aid,), one=True)
    assert row["model"] == "PowerEdge R750"

    # 4. devicecomp static json_each queries return dicts cleanly
    rmap = devicecomp.rows_for_assets([aid])
    assert isinstance(rmap, dict) and aid in rmap

    # 5. catfulfill_server audit with & without org_id
    s_all = catfulfill_server.audit_server_catalog_provisioning(None)
    s_org = catfulfill_server.audit_server_catalog_provisioning(1)
    assert isinstance(s_all, dict) and isinstance(s_org, dict)

    # 6. cischecks, dcim, profiles import cleanly
    assert cischecks is not None and dcim is not None and profiles is not None
