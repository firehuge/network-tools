"""Tests for v18.40 Enterprise Cloud-Native Kubernetes, Container Supply-Chain Admission (Cosign / OPA / Kyverno), Runtime Falco / eBPF & NSA / CISA Kubernetes Hardening Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1840_k8s_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/k8s-container-nsa-cisa-admission-audit"
TABLE = "k_k8s_nsa_cisa_clusters"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.40 enterprise cloud-native Kubernetes"
COLUMNS = (
    "id", "org_id", "cluster_code", "cluster_name", "cluster_owner", "k8s_distro", "cluster_tier",
    "cosign_admission_blocking", "non_root_readonly_pods_pct", "privileged_pods_count", "etcd_kms_encrypted",
    "default_deny_netpol_pct", "runtime_ebpf_falco_enabled", "rbac_cluster_admin_bindings",
    "open_crit_high_image_cves", "last_cis_kube_bench_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_clusters", "pass_count", "warn_count", "fail_count", "admission_signing_gap_count",
    "non_root_gap_count", "etcd_kms_gap_count", "netpol_gap_count", "runtime_ebpf_gap_count",
    "kube_bench_overdue_count", "privileged_pods_total", "open_crit_high_image_cves_total",
    "avg_non_root_pods_pct", "avg_default_deny_netpol_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "NSA-CISA-Kubernetes-Hardening-v1.2", "NIST-SP-800-190-Container-Security",
    "DoD-DevSecOps-Iron-Bank", "CIS-Kubernetes-Benchmark-v1.9",
]
SEED_CODES = ["K8S-01", "K8S-02", "K8S-03", "K8S-04", "K8S-05", "K8S-06"]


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
    kcontracts.ensure_k8s_nsa_cisa_clusters_table()
    c.execute("DELETE FROM k_k8s_nsa_cisa_clusters")


def _cluster(c, code, name="Generic Kubernetes Cluster", **kw):
    row = dict(
        org_id=1, cluster_code=code, cluster_name=name, cluster_owner="Example Platform Owner",
        k8s_distro="RKE2 FIPS", cluster_tier="enterprise-prod", cosign_admission_blocking=1,
        non_root_readonly_pods_pct=98.0, privileged_pods_count=0, etcd_kms_encrypted=1,
        default_deny_netpol_pct=98.0, runtime_ebpf_falco_enabled=1, rbac_cluster_admin_bindings=2,
        open_crit_high_image_cves=0, last_cis_kube_bench_date=_ago(30), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_k8s_nsa_cisa_clusters(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["clusters"] if z["cluster_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1840", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1840_k8s_nsa_cisa_demo(s, 1, {})
    mod.seed_1840_k8s_nsa_cisa_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_k8s_nsa_cisa_clusters ORDER BY cluster_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_k8s_nsa_cisa_clusters(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(K8S_NSA_CISA_CLUSTERS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.K8S_NSA_CISA_CLUSTERS_SCHEMA)
    scratch.executescript(kcontracts.K8S_NSA_CISA_CLUSTERS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_k8s_nsa_cisa_clusters)").fetchall()]
    scratch.execute("INSERT INTO k_k8s_nsa_cisa_clusters(org_id, cluster_code, cluster_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_k8s_nsa_cisa_clusters(org_id, cluster_code, cluster_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_k8s_nsa_cisa_clusters(org_id, cluster_code, cluster_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_clusters_two_fail_two_warn_two_pass(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["cluster_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["cluster_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1840_k8s_nsa_cisa_demo(s, org, A)" in main_src
        assert main_src.index("seed_1820_ot_ics_iec62443_demo(s, org, A)") < main_src.index("seed_1840_k8s_nsa_cisa_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["cluster_code"]: x for x in d["clusters"]}
    s = d["summary"]
    assert s["total_clusters"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["K8S-01"]["verdict"] == "fail" and m["K8S-02"]["verdict"] == "fail"
    assert m["K8S-03"]["verdict"] == "warn" and m["K8S-04"]["verdict"] == "warn"
    assert m["K8S-05"]["verdict"] == "pass" and m["K8S-06"]["verdict"] == "pass"
    assert m["K8S-01"]["admission_signing_gap"] and m["K8S-01"]["etcd_kms_gap"] and m["K8S-01"]["privileged_pods_count"] == 3
    assert m["K8S-02"]["non_root_gap"] and not m["K8S-02"]["admission_signing_gap"] and m["K8S-02"]["open_crit_high_image_cves"] == 2
    assert m["K8S-03"]["non_root_gap"] and not m["K8S-03"]["netpol_gap"]
    assert m["K8S-04"]["runtime_ebpf_gap"] and m["K8S-04"]["netpol_gap"] and m["K8S-04"]["kube_bench_overdue"]
    assert m["K8S-04"]["days_since_cis_kube_bench"] == 120
    assert m["K8S-06"]["days_since_cis_kube_bench"] == 90 and not m["K8S-06"]["kube_bench_overdue"]
    assert m["K8S-05"]["findings"] == [] and m["K8S-06"]["findings"] == []


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["admission_signing_gap_count"] == 1
    assert s["non_root_gap_count"] == 3
    assert s["etcd_kms_gap_count"] == 1
    assert s["netpol_gap_count"] == 2
    assert s["runtime_ebpf_gap_count"] == 2
    assert s["kube_bench_overdue_count"] == 2
    assert s["privileged_pods_total"] == 4
    assert s["open_crit_high_image_cves_total"] == 8
    assert s["avg_non_root_pods_pct"] == round((62 + 97 + 88 + 96 + 99 + 96) / 6, 1)
    assert s["avg_default_deny_netpol_pct"] == round((45 + 96 + 97 + 90 + 99 + 97) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert s["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_query_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, cluster_tier="mission-prod")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-01", "K8S-05"]
    assert d["filters"]["cluster_tier"] == "mission-prod"
    d = _get(client, cluster_tier="ENTERPRISE-PROD")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-02", "K8S-04", "K8S-06"]
    d = _get(client, cluster_tier="staging-dev")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-03"]
    d = _get(client, status="remediation")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-01", "K8S-02"]
    d = _get(client, status="active")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-03", "K8S-04", "K8S-05", "K8S-06"]
    d = _get(client, status="archived")
    assert d["clusters"] == [] and d["summary"]["total_clusters"] == 0
    d = _get(client, admission_signing_gap="true")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-01"]
    d = _get(client, admission_signing_gap="false")
    assert len(d["clusters"]) == 5
    d = _get(client, non_root_gap="true")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-01", "K8S-02", "K8S-03"]
    d = _get(client, non_root_gap="false")
    assert len(d["clusters"]) == 3
    d = _get(client, netpol_gap="true")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-01", "K8S-04"]
    d = _get(client, netpol_gap="false")
    assert len(d["clusters"]) == 4
    d = _get(client, runtime_ebpf_gap="true")
    assert [x["cluster_code"] for x in d["clusters"]] == ["K8S-01", "K8S-04"]
    d = _get(client, runtime_ebpf_gap="false")
    assert len(d["clusters"]) == 4
    d = _get(client, cluster_tier="bogus", status="bogus", admission_signing_gap="maybe")
    assert d["filters"] == {"cluster_tier": None, "status": None, "admission_signing_gap": None,
                            "non_root_gap": None, "netpol_gap": None, "runtime_ebpf_gap": None}
    assert d["summary"]["total_clusters"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_verdict_rules_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _cluster(c, "C-OK")
        _cluster(c, "C-COSIGN", cosign_admission_blocking=0)
        _cluster(c, "C-ETCD", etcd_kms_encrypted=0)
        _cluster(c, "C-PRIV", privileged_pods_count=1)
        _cluster(c, "C-NR79", non_root_readonly_pods_pct=79.9)
        _cluster(c, "C-NR80", non_root_readonly_pods_pct=80.0)
        _cluster(c, "C-NR95", non_root_readonly_pods_pct=95.0)
        _cluster(c, "C-NP59", default_deny_netpol_pct=59.9)
        _cluster(c, "C-NP60", default_deny_netpol_pct=60.0)
        _cluster(c, "C-NP95", default_deny_netpol_pct=95.0)
        _cluster(c, "C-RBAC9", rbac_cluster_admin_bindings=9)
        _cluster(c, "C-RBAC8", rbac_cluster_admin_bindings=8)
        _cluster(c, "C-RBAC4", rbac_cluster_admin_bindings=4)
        _cluster(c, "C-RBAC3", rbac_cluster_admin_bindings=3)
        _cluster(c, "C-CVE", open_crit_high_image_cves=1)
        _cluster(c, "C-FALCO", runtime_ebpf_falco_enabled=0)
        _cluster(c, "C-BENCH90", last_cis_kube_bench_date=_ago(90))
        _cluster(c, "C-BENCH91", last_cis_kube_bench_date=_ago(91))
        _cluster(c, "C-BENCH-NONE", last_cis_kube_bench_date=None)
    d = _get(TestClient(fastapi_app))
    v = {x["cluster_code"]: x["verdict"] for x in d["clusters"]}
    for code in ("C-OK", "C-NR95", "C-NP95", "C-RBAC3", "C-BENCH90"):
        assert v[code] == "pass", code
    for code in ("C-COSIGN", "C-ETCD", "C-PRIV", "C-NR79", "C-NP59", "C-RBAC9", "C-CVE"):
        assert v[code] == "fail", code
    for code in ("C-NR80", "C-NP60", "C-RBAC8", "C-RBAC4", "C-FALCO", "C-BENCH91", "C-BENCH-NONE"):
        assert v[code] == "warn", code
    assert _one(d, "C-BENCH-NONE")["days_since_cis_kube_bench"] is None
    assert _one(d, "C-PRIV")["non_root_gap"] is True
    assert _one(d, "C-COSIGN")["admission_signing_gap"] is True


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-k8s-container-nsa-cisa-admission-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Cloud-Native Kubernetes")
    assert "Clusters audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "k8s_cosign_admission_not_blocking" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_k8s_nsa_cisa_clusters_table()
        c.execute("DROP TABLE IF EXISTS k_k8s_nsa_cisa_clusters")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_clusters"] == 0 and s["compliance_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("compliance_score_pct", "crosswalk_ids"))
    assert d["clusters"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_k8s_nsa_cisa_clusters)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Clusters audited: 0" in r.text


def test_openapi_spec_and_single_objects_registration(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    assert "k8s-container-nsa-cisa-admission-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "k8s-container-nsa-cisa-admission-audit" in (ROOT / "docs/api/README.md").read_text()


def test_new_sources_scrubbed(monkeypatch):
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1840_k8s_nsa_cisa_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/k8s-container-nsa-cisa-admission-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1840_k8s_container_nsa_cisa_admission_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
