"""Tests for v19.50 Enterprise Ransomware Resilience, Immutable WORM Backup Vault, Isolated Cleanroom & Restore Drill RTO Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1950_ransomware_cleanroom_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ransomware-immutable-cleanroom-audit"
TABLE = "k_ransomware_cleanroom_vaults"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.50 enterprise ransomware resilience"
COLUMNS = (
    "id", "org_id", "vault_code", "vault_name", "workload_tier", "status", "protected_workloads",
    "backup_job_success_pct", "immutable_worm_vault_enabled", "rule_32110_verified",
    "backup_plane_isolated_mfa", "pre_restore_malware_scan_enabled", "ad_tier0_restore_tested",
    "target_rto_hours", "measured_cleanroom_rto_hours", "last_cleanroom_drill_date", "notes",
)
SUMMARY_KEYS = (
    "total_vaults", "total_protected_workloads", "pass_count", "warn_count", "fail_count",
    "immutability_gap_count", "isolation_scan_gap_count", "rto_drill_gap_count", "backup_health_gap_count",
    "weighted_backup_success_pct", "avg_measured_rto_hours", "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-53-CP-4", "NIST-SP-800-53-CP-6", "NIST-SP-800-53-CP-9", "NIST-SP-800-53-CP-10", "NIST-SP-800-53-SI-3",
    "NIST-IR-8374-PR.DS", "NIST-IR-8374-PR.IP", "NIST-IR-8374-RS.MI", "NIST-IR-8374-RC.RP",
    "CISA-StopRansomware-Guide", "DORA-Arts-11-12",
    "SOC2-A1.2", "SOC2-A1.3", "SOC2-CC7.4",
    "ISO-27001-A.8.13", "ISO-27001-A.5.29", "ISO-27001-A.5.30",
]
SEED_CODES = ["RNW-01", "RNW-02", "RNW-03", "RNW-04", "RNW-05", "RNW-06"]
WL = {"RNW-01": 40, "RNW-02": 120, "RNW-03": 200, "RNW-04": 60, "RNW-05": 90, "RNW-06": 25}


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_ransomware_cleanroom_vaults_table()
    c.execute("DELETE FROM k_ransomware_cleanroom_vaults")


def _vault(c, code, name="Generic Backup Vault", **kw):
    row = dict(
        org_id=1, vault_code=code, vault_name=name, workload_tier="tier1_mission", status="active",
        protected_workloads=50, backup_job_success_pct=99.0, immutable_worm_vault_enabled=1, rule_32110_verified=1,
        backup_plane_isolated_mfa=1, pre_restore_malware_scan_enabled=1, ad_tier0_restore_tested=1,
        target_rto_hours=4.0, measured_cleanroom_rto_hours=3.0, last_cleanroom_drill_date=_ago(30), notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ransomware_cleanroom_vaults(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["vaults"] if z["vault_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1950", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_1950_ransomware_cleanroom_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_ransomware_cleanroom_vaults ORDER BY vault_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ransomware_cleanroom_vaults(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code == 401
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(RANSOMWARE_CLEANROOM_VAULTS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.RANSOMWARE_CLEANROOM_VAULTS_SCHEMA)
    scratch.executescript(kcontracts.RANSOMWARE_CLEANROOM_VAULTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ransomware_cleanroom_vaults)").fetchall()]
    scratch.execute("INSERT INTO k_ransomware_cleanroom_vaults(org_id, vault_code, vault_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_ransomware_cleanroom_vaults(org_id, vault_code, vault_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_ransomware_cleanroom_vaults(org_id, vault_code, vault_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT workload_tier, status, target_rto_hours, immutable_worm_vault_enabled FROM k_ransomware_cleanroom_vaults WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == ("tier1_mission", "active", 4.0, 0)
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ransomware_cleanroom_vaults_table()
        c.execute("DROP TABLE IF EXISTS k_ransomware_cleanroom_vaults")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_vaults"] == 0 and s["overall_readiness_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_readiness_status")
    assert d["vaults"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ransomware_cleanroom_vaults)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Vaults audited: 0" in r.text


def test_seeded_demo_summary_weighted_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["vault_code"] for r in rows] == SEED_CODES
        assert {r["workload_tier"] for r in rows} == {"tier0_identity", "tier1_mission", "tier2_enterprise", "tier3_archive"}
        assert {r["status"] for r in rows} == {"active", "remediating", "migrating"}
        main_src = inspect.getsource(mod.main)
        assert "seed_1950_ransomware_cleanroom_demo(s, org, A)" in main_src
        assert main_src.index("seed_1930_data_residency_sovereign_demo(s, org, A)") < main_src.index("seed_1950_ransomware_cleanroom_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["vault_code"]: x for x in d["vaults"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_vaults"] == 6
    assert s["total_protected_workloads"] == sum(WL.values())
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["RNW-01"]["verdict"] == "fail" and m["RNW-02"]["verdict"] == "fail"
    assert m["RNW-03"]["verdict"] == "warn" and m["RNW-04"]["verdict"] == "warn"
    assert m["RNW-05"]["verdict"] == "pass" and m["RNW-06"]["verdict"] == "pass"
    assert s["overall_readiness_status"] == "fail"
    r1 = m["RNW-01"]
    assert r1["immutability_gap"] and r1["isolation_scan_gap"] and r1["rto_drill_gap"] and r1["backup_health_gap"]
    assert r1["drill_age_days"] == 400 and r1["rto_met"] is False
    assert m["RNW-02"]["immutability_gap"] and not m["RNW-02"]["isolation_scan_gap"]
    assert m["RNW-02"]["rule_32110_verified"] == 0
    assert m["RNW-03"]["backup_health_gap"] and not m["RNW-03"]["immutability_gap"] and not m["RNW-03"]["rto_drill_gap"]
    assert m["RNW-04"]["rto_drill_gap"] and m["RNW-04"]["rto_met"] is False and m["RNW-04"]["drill_age_days"] == 200
    assert not m["RNW-04"]["immutability_gap"]
    assert m["RNW-06"]["drill_age_days"] == 180 and not m["RNW-06"]["rto_drill_gap"] and m["RNW-06"]["rto_met"] is True
    assert m["RNW-05"]["findings"] == [] and m["RNW-06"]["findings"] == []
    assert s["immutability_gap_count"] == 2
    assert s["isolation_scan_gap_count"] == 1
    assert s["rto_drill_gap_count"] == 2
    assert s["backup_health_gap_count"] == 2
    total = sum(WL.values())
    by = {r["vault_code"]: r for r in rows}
    exp = round(sum(by[c]["backup_job_success_pct"] * WL[c] for c in SEED_CODES) / total, 1)
    assert s["weighted_backup_success_pct"] == exp
    exp_rto = round(sum(by[c]["measured_cleanroom_rto_hours"] for c in SEED_CODES) / 6, 1)
    assert s["avg_measured_rto_hours"] == exp_rto
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_gap_tier_and_status_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, workload_tier="tier0_identity")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-01", "RNW-06"]
    d = _get(client, workload_tier="TIER1_MISSION")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-02", "RNW-05"]
    assert d["filters"]["workload_tier"] == "tier1_mission"
    d = _get(client, workload_tier="tier2_enterprise")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-03"]
    d = _get(client, workload_tier="tier3_archive")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-04"]
    d = _get(client, status="remediating")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-01", "RNW-02"]
    d = _get(client, status="migrating")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-04"]
    d = _get(client, status="active")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-03", "RNW-05", "RNW-06"]
    d = _get(client, immutability_gap="true")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-01", "RNW-02"]
    d = _get(client, immutability_gap="0")
    assert len(d["vaults"]) == 4
    d = _get(client, isolation_scan_gap="yes")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-01"]
    d = _get(client, isolation_scan_gap="false")
    assert len(d["vaults"]) == 5
    d = _get(client, rto_drill_gap="1")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-01", "RNW-04"]
    d = _get(client, rto_drill_gap="no")
    assert len(d["vaults"]) == 4
    d = _get(client, backup_health_gap="true")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-01", "RNW-03"]
    d = _get(client, backup_health_gap="false")
    assert len(d["vaults"]) == 4
    d = _get(client, workload_tier="tier1_mission", status="active", backup_health_gap="false")
    assert [x["vault_code"] for x in d["vaults"]] == ["RNW-05"]
    d = _get(client, workload_tier="bogus", status="bogus", immutability_gap="maybe")
    assert d["filters"] == {"workload_tier": None, "status": None, "immutability_gap": None,
                            "isolation_scan_gap": None, "rto_drill_gap": None, "backup_health_gap": None}
    assert d["summary"]["total_vaults"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-ransomware-immutable-cleanroom-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Ransomware Resilience")
    assert "Vaults audited: 6 (pass 2, warn 2, fail 2)" in txt
    assert "## Summary" in txt and "## Vaults" in txt and "| Vault | Name |" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "ransomware_immutable_worm_vault_disabled" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_tier0_ad_restore_and_32110_fail_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vault(c, "T-OK")
        _vault(c, "T-NOWORM", immutable_worm_vault_enabled=0)
        _vault(c, "T-T0-RULE", workload_tier="tier0_identity", rule_32110_verified=0)
        _vault(c, "T-T1-RULE", workload_tier="tier1_mission", rule_32110_verified=0)
        _vault(c, "T-T2-RULE", workload_tier="tier2_enterprise", rule_32110_verified=0)
        _vault(c, "T-T3-RULE", workload_tier="tier3_archive", rule_32110_verified=0)
        _vault(c, "T-T0-AD", workload_tier="tier0_identity", ad_tier0_restore_tested=0)
        _vault(c, "T-T1-AD", workload_tier="tier1_mission", ad_tier0_restore_tested=0)
        _vault(c, "T-ISO", backup_plane_isolated_mfa=0)
        _vault(c, "T-SCAN", pre_restore_malware_scan_enabled=0)
    d = _get(TestClient(fastapi_app))
    v = {x["vault_code"]: x["verdict"] for x in d["vaults"]}
    assert v["T-OK"] == "pass" and _one(d, "T-OK")["findings"] == []
    assert v["T-NOWORM"] == "fail" and _one(d, "T-NOWORM")["immutability_gap"] is True
    assert "ransomware_immutable_worm_vault_disabled" in [f["code"] for f in _one(d, "T-NOWORM")["findings"]]
    assert v["T-T0-RULE"] == "fail" and _one(d, "T-T0-RULE")["immutability_gap"] is True
    assert v["T-T1-RULE"] == "fail" and _one(d, "T-T1-RULE")["immutability_gap"] is True
    assert "ransomware_rule_32110_not_verified" in [f["code"] for f in _one(d, "T-T1-RULE")["findings"]]
    assert v["T-T2-RULE"] == "pass" and _one(d, "T-T2-RULE")["immutability_gap"] is False
    assert v["T-T3-RULE"] == "pass" and _one(d, "T-T3-RULE")["immutability_gap"] is False
    assert v["T-T0-AD"] == "fail" and _one(d, "T-T0-AD")["isolation_scan_gap"] is True
    assert "ransomware_ad_tier0_restore_not_tested" in [f["code"] for f in _one(d, "T-T0-AD")["findings"]]
    assert v["T-T1-AD"] == "pass" and _one(d, "T-T1-AD")["isolation_scan_gap"] is False
    assert v["T-ISO"] == "fail" and _one(d, "T-ISO")["isolation_scan_gap"] is True
    assert v["T-SCAN"] == "fail" and _one(d, "T-SCAN")["isolation_scan_gap"] is True


def test_rto_backup_health_and_drill_age_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vault(c, "R-EQ", measured_cleanroom_rto_hours=4.0)
        _vault(c, "R-OVER", measured_cleanroom_rto_hours=4.5)
        _vault(c, "R-15X", measured_cleanroom_rto_hours=6.0)
        _vault(c, "R-OVER15X", measured_cleanroom_rto_hours=6.1)
        _vault(c, "B-98", backup_job_success_pct=98.0)
        _vault(c, "B-96", backup_job_success_pct=96.0)
        _vault(c, "B-95", backup_job_success_pct=95.0)
        _vault(c, "B-94", backup_job_success_pct=94.9)
        _vault(c, "D-180", last_cleanroom_drill_date=_ago(180))
        _vault(c, "D-181", last_cleanroom_drill_date=_ago(181))
        _vault(c, "D-365", last_cleanroom_drill_date=_ago(365))
        _vault(c, "D-366", last_cleanroom_drill_date=_ago(366))
        _vault(c, "D-NONE", last_cleanroom_drill_date="")
        _vault(c, "D-BAD", last_cleanroom_drill_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    v = {x["vault_code"]: x["verdict"] for x in d["vaults"]}
    assert v["R-EQ"] == "pass" and _one(d, "R-EQ")["rto_met"] is True
    assert v["R-OVER"] == "warn" and _one(d, "R-OVER")["rto_drill_gap"] is True and _one(d, "R-OVER")["rto_met"] is False
    assert v["R-15X"] == "warn"
    assert v["R-OVER15X"] == "fail"
    assert "ransomware_cleanroom_rto_above_1_5x_target" in [f["code"] for f in _one(d, "R-OVER15X")["findings"]]
    assert v["B-98"] == "pass" and _one(d, "B-98")["backup_health_gap"] is False
    assert v["B-96"] == "warn" and _one(d, "B-96")["backup_health_gap"] is True
    assert v["B-95"] == "warn"
    assert v["B-94"] == "fail"
    assert v["D-180"] == "pass" and _one(d, "D-180")["drill_age_days"] == 180
    assert v["D-181"] == "warn" and _one(d, "D-181")["rto_drill_gap"] is True
    assert v["D-365"] == "warn" and _one(d, "D-365")["drill_age_days"] == 365
    assert v["D-366"] == "fail" and _one(d, "D-366")["drill_age_days"] == 366
    assert v["D-NONE"] == "fail" and _one(d, "D-NONE")["drill_age_days"] is None
    assert v["D-BAD"] == "fail" and _one(d, "D-BAD")["rto_drill_gap"] is True


def test_idempotent_seeder_rerun():
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1950_ransomware_cleanroom_demo(s, 1, {})
        first = [tuple(r) for r in s.db.execute("SELECT * FROM k_ransomware_cleanroom_vaults ORDER BY vault_code").fetchall()]
        mod.seed_1950_ransomware_cleanroom_demo(s, 1, {})
        mod.seed_1950_ransomware_cleanroom_demo(s, 1, {})
        again = [tuple(r) for r in s.db.execute("SELECT * FROM k_ransomware_cleanroom_vaults ORDER BY vault_code").fetchall()]
        s.db.close()
    assert len(first) == 6 and first == again


def test_crosswalk_ids_and_spec_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "ransomware-immutable-cleanroom-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ransomware-immutable-cleanroom-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1950_ransomware_cleanroom_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/ransomware-immutable-cleanroom-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
