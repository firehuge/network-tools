"""Tests for v1.30 FAR 52.227 / DFARS 252.227-7013 & 7014 IP, Technical Data Rights, Pre-Award Assertions & SBIR Data Protection Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v130_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/data-rights-ip-audit"


def _day(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _asset(c, name, cid=1, **kw):
    row = dict(
        org_id=1, contract_id=cid, asset_name=name, ip_category="computer_software", asserted_rights="restricted",
        preaward_7017_filed=1, marking_legend_verified=1, private_expense_documented=1, copyleft_oss_conflict=0,
        challenge_status="none", challenge_due_ts="", sbir_expiry_ts="", estimated_ip_value_dollars=1000.0, notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_ip_data_rights({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _reset():
    kcontracts.ensure_ip_data_rights_table()
    with conn() as c:
        c.execute("DELETE FROM k_ip_data_rights")


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _get(params=""):
    r = TestClient(fastapi_app).get(URL + params)
    assert r.status_code == 200, r.text
    return r


def _load_seed():
    path = Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py"
    spec = importlib.util.spec_from_file_location("seed_full_demo_v130", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _S:
    def __init__(self, d):
        self.db = d

    def has_table(self, t):
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None


def test_migrate_creates_table_with_columns():
    src = Path(kcontracts.__file__).read_text()
    mig = src.split("def migrate():", 1)[1]
    assert "c.executescript(IP_DATA_RIGHTS_SCHEMA)" in mig.split("\ndef ", 1)[0]
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ip_data_rights")
    kcontracts.ensure_ip_data_rights_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ip_data_rights)").fetchall()}
    expected = {
        "id", "org_id", "contract_id", "asset_name", "ip_category", "asserted_rights", "preaward_7017_filed",
        "marking_legend_verified", "private_expense_documented", "copyleft_oss_conflict", "challenge_status",
        "challenge_due_ts", "sbir_expiry_ts", "estimated_ip_value_dollars", "notes", "created_ts",
    }
    assert expected <= cols


def test_clean_compliant_case_and_scope(monkeypatch):
    seen = _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Clean Restricted Engine", asserted_rights="restricted", estimated_ip_value_dollars=4500000.0)
        _asset(c, "Unlimited Manual", asserted_rights="unlimited", preaward_7017_filed=0, marking_legend_verified=0,
               private_expense_documented=0, copyleft_oss_conflict=1)
    d = _get().json()
    assert seen == ["compliance:read"]
    assert d["findings"] == []
    assert d["ip_protection_score"] == 100.0 and d["grade"] == "A"
    assert d["ip_forfeiture_risk_level"] == "Low"
    assert d["total_ip_portfolio_value_dollars"] == 4501000.0
    assert d["ip_value_at_risk_dollars"] == 0.0
    assert d["marking_compliant_pct"] == 100.0 and d["preaward_7017_pct"] == 100.0
    for k in ("summary", "by_contract", "assets", "findings", "remediation_plan", "references"):
        assert k in d
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("FAR 52.227-14", "DFARS 252.227-7013", "DFARS 252.227-7014", "DFARS 252.227-7017", "DFARS 252.227-7018", "DFARS 252.227-7037"):
        assert want in cites


def test_empty_table_is_clean(monkeypatch):
    _auth(monkeypatch)
    _reset()
    d = _get().json()
    assert d["summary"]["assets_audited"] == 0 and d["ip_protection_score"] == 100.0 and d["ip_forfeiture_risk_level"] == "Low"


def test_preaward_and_marking_critical(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Parser", preaward_7017_filed=0, marking_legend_verified=0, estimated_ip_value_dollars=2800000.0)
        _asset(c, "GPR Design", asserted_rights="gpr", preaward_7017_filed=0)
    d = _get().json()
    codes = _codes(d)
    assert len(codes["missing_preaward_7017_assertion"]) == 2
    assert len(codes["missing_restrictive_marking_legend"]) == 1
    assert all(f["severity"] == "CRITICAL" for f in d["findings"])
    assert d["ip_protection_score"] == 40.0 and d["grade"] == "F"
    assert d["ip_forfeiture_risk_level"].startswith("Critical")
    assert d["marking_compliant_pct"] == 50.0 and d["preaward_7017_pct"] == 0.0


def test_private_expense_and_copyleft_high(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Analytics SDK", asserted_rights="commercial", copyleft_oss_conflict=1, private_expense_documented=0)
        _asset(c, "Limited Drawing", asserted_rights="limited", private_expense_documented=0)
        _asset(c, "SBIR Item", asserted_rights="sbir", private_expense_documented=0)
    d = _get().json()
    codes = _codes(d)
    assert sorted(f["asset_name"] for f in codes["missing_private_expense_evidence"]) == ["Analytics SDK", "Limited Drawing"]
    assert [f["asset_name"] for f in codes["copyleft_oss_ip_contamination"]] == ["Analytics SDK"]
    assert all(f["severity"] == "HIGH" for f in d["findings"])
    assert d["ip_protection_score"] == 70.0 and d["grade"] == "C"
    assert d["ip_forfeiture_risk_level"] == "Elevated"


def test_open_7037_challenge(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Sensor Firmware", asserted_rights="limited", challenge_status="open_challenge", challenge_due_ts=_day(18))
        _asset(c, "Answered Firmware", challenge_status="responded")
        _asset(c, "Closed Firmware", challenge_status="resolved")
    d = _get().json()
    codes = _codes(d)
    hits = codes["open_dfars_7037_rights_challenge"]
    assert len(hits) == 1 and hits[0]["asset_name"] == "Sensor Firmware" and hits[0]["severity"] == "CRITICAL"
    assert "18 day(s) remaining" in hits[0]["detail"]


def test_sbir_expiry_and_warn_days(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Expired SBIR", asserted_rights="sbir", sbir_expiry_ts=_day(-10))
        _asset(c, "Soon SBIR", asserted_rights="sbir", sbir_expiry_ts=_day(90))
        _asset(c, "Later SBIR", asserted_rights="sbir", sbir_expiry_ts=_day(300))
        _asset(c, "Unparsed SBIR", asserted_rights="sbir", sbir_expiry_ts="not-a-date")
        _asset(c, "Non SBIR", asserted_rights="restricted", sbir_expiry_ts=_day(-10))
    d = _get().json()
    codes = _codes(d)
    assert [f["asset_name"] for f in codes["sbir_protection_expired"]] == ["Expired SBIR"]
    assert codes["sbir_protection_expired"][0]["severity"] == "HIGH"
    assert [f["asset_name"] for f in codes["sbir_protection_expiring_soon"]] == ["Soon SBIR"]
    assert codes["sbir_protection_expiring_soon"][0]["severity"] == "MEDIUM"
    assert d["sbir_warn_days"] == 180
    d2 = _get("?sbir_warn_days=60").json()
    assert d2["sbir_warn_days"] == 60
    assert "sbir_protection_expiring_soon" not in _codes(d2)
    d3 = _get("?sbir_warn_days=400").json()
    assert sorted(f["asset_name"] for f in _codes(d3)["sbir_protection_expiring_soon"]) == ["Later SBIR", "Soon SBIR"]
    assert d["ip_protection_score"] == 86.0 and d["grade"] == "B" and d["ip_forfeiture_risk_level"] == "Elevated"


def test_ip_value_at_risk_deduplicated(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Multi Finding Asset", preaward_7017_filed=0, marking_legend_verified=0, private_expense_documented=0,
               copyleft_oss_conflict=1, estimated_ip_value_dollars=1000000.0)
        _asset(c, "Medium Only Asset", asserted_rights="sbir", sbir_expiry_ts=_day(30), estimated_ip_value_dollars=500000.0)
        _asset(c, "Clean Asset", estimated_ip_value_dollars=250000.0)
    d = _get().json()
    multi = [a for a in d["assets"] if a["asset_name"] == "Multi Finding Asset"][0]
    assert len(multi["finding_codes"]) == 4 and multi["at_risk"] is True
    assert d["ip_value_at_risk_dollars"] == 1000000.0
    assert d["total_ip_portfolio_value_dollars"] == 1750000.0
    assert d["summary"]["assets_at_risk"] == 1
    assert [a["at_risk"] for a in d["assets"] if a["asset_name"] != "Multi Finding Asset"] == [False, False]


def test_contract_id_filter(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Contract One Asset", cid=1, preaward_7017_filed=0)
        _asset(c, "Contract Two Asset", cid=2, marking_legend_verified=0)
    d = _get("?contract_id=2").json()
    assert d["contract_id_filter"] == 2
    assert [a["asset_name"] for a in d["assets"]] == ["Contract Two Asset"]
    assert [f["code"] for f in d["findings"]] == ["missing_restrictive_marking_legend"]
    assert [b["contract_id"] for b in d["by_contract"]] == [2]
    assert _get().json()["summary"]["assets_audited"] == 2


def test_markdown_formats(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _asset(c, "Parser", preaward_7017_filed=0)
    for fmt in ("md", "markdown"):
        r = _get(f"?format={fmt}")
        assert r.headers["content-type"].startswith("text/markdown")
        assert "Executive IP & Technical Data Rights Protection Report" in r.text
        assert "missing_preaward_7017_assertion" in r.text
        assert "DFARS 252.227-7037" in r.text
    assert _get("?format=json").headers["content-type"].startswith("application/json")


def test_seed_130_data_rights_ip_demo_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, contract_no TEXT)")
    for i in range(1, 6):
        db.execute("INSERT INTO fin_customer_contracts(id, org_id, name, contract_no) VALUES(?, 1, ?, ?)", (i, f"Demo Contract {i}", f"DEMO-{i}"))
    s = _S(db)
    mod.seed_130_data_rights_ip_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_ip_data_rights").fetchone()[0]
    mod.seed_130_data_rights_ip_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_ip_data_rights").fetchone()[0]
    assert n1 == n2 == 5
    assert db.execute("SELECT COUNT(DISTINCT contract_id) FROM k_ip_data_rights").fetchone()[0] == 5
    soon = db.execute("SELECT sbir_expiry_ts FROM k_ip_data_rights WHERE asserted_rights='sbir'").fetchone()[0]
    assert dt.date.fromisoformat(soon[:10]) == dt.date.today() + dt.timedelta(days=90)
    due = db.execute("SELECT challenge_due_ts FROM k_ip_data_rights WHERE challenge_status='open_challenge'").fetchone()[0]
    assert dt.date.fromisoformat(due[:10]) == dt.date.today() + dt.timedelta(days=18)

    src = (Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_130_data_rights_ip_demo(s, org, A)" in src
    assert src.index("seed_111_cas_ics_demo(s, org, A)") < src.index("seed_130_data_rights_ip_demo(s, org, A)")

    _reset()
    cols = [r[1] for r in db.execute("PRAGMA table_info(k_ip_data_rights)").fetchall()]
    rows = db.execute("SELECT * FROM k_ip_data_rights").fetchall()
    with conn() as c:
        for row in rows:
            vals = dict(zip(cols, tuple(row)))
            vals.pop("id", None)
            vals.pop("created_ts", None)
            names = ", ".join(vals)
            c.execute(f"INSERT INTO k_ip_data_rights({names}) VALUES({', '.join('?' * len(vals))})", tuple(vals.values()))
    db.close()
    d = _get().json()
    per = {a["asset_name"]: sorted(a["finding_codes"]) for a in d["assets"]}
    assert per["Restricted Computer Software Engine"] == []
    assert per["Proprietary Telemetry Parser"] == ["missing_preaward_7017_assertion", "missing_restrictive_marking_legend"]
    assert per["Commercial Analytics SDK"] == ["copyleft_oss_ip_contamination", "missing_private_expense_evidence"]
    assert per["Tactical Sensor Firmware"] == ["open_dfars_7037_rights_challenge"]
    assert per["Phase III SBIR Autonomy Module"] == ["sbir_protection_expiring_soon"]
    assert d["total_ip_portfolio_value_dollars"] == 13800000.0
    assert d["ip_value_at_risk_dollars"] == 7900000.0
    assert d["summary"]["critical_findings"] == 3 and d["summary"]["high_findings"] == 2 and d["summary"]["medium_findings"] == 1
    assert d["ip_protection_score"] == 16.0 and d["grade"] == "F"
