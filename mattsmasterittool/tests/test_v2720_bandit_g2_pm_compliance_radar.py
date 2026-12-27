"""v2720 GA Gate G2: Bandit hardening of app/p4/pm.py, app/p4/milestones.py, app/p4/compworkspace.py,
app/p4/opportunity_radar.py and app/p4/evidencepkg.py (static SQL, json_each id lists, HTTPS-only opener),
plus functional checks of the refactored queries."""
from __future__ import annotations

import datetime as dt
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import zipfile

D = tempfile.mkdtemp(prefix="v2720-")
os.environ["ITOPS_DB"] = D + "/t.db"
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pytest

FILES = ["app/p4/pm.py", "app/p4/milestones.py", "app/p4/compworkspace.py", "app/p4/opportunity_radar.py", "app/p4/evidencepkg.py"]
BANDIT = pathlib.Path("/workspace/b84-work/scanvenv/bin/bandit")
ADMIN = {"username": "v2720admin", "group_list": ["PM", "Network", "Server", "ISSO"], "is_platform_admin": True, "is_admin": True}


def test_no_nosec_in_five_modules():
    for f in FILES:
        src = (ROOT / f).read_text()
        assert "nosec" not in src, f


def test_bandit_zero_medium_high():
    if not BANDIT.exists():
        pytest.skip("bandit scan environment not present")
    out = subprocess.run([str(BANDIT), "-ll", "-f", "json", *FILES], cwd=ROOT, capture_output=True, text=True, timeout=120)
    data = json.loads(out.stdout)
    bad = [(r["filename"], r["line_number"], r["test_id"]) for r in data["results"] if r["issue_severity"] in ("MEDIUM", "HIGH")]
    assert bad == [], bad
    assert data["metrics"]["_totals"]["nosec"] == 0


@pytest.fixture(scope="module")
def mods():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app):
        from app.p4 import pm as PM, milestones as MS, compworkspace as CW, opportunity_radar as OR, evidencepkg as EP
        for m in (PM, MS, CW, OR, EP):
            if hasattr(m, "migrate"):
                try: m.migrate()
                except Exception: pass
        yield PM, MS, CW, OR, EP


def _org(name):
    from app.db import ex
    return ex("INSERT INTO orgs(name) VALUES(?)", (name,))


def _cols(table):
    from app.db import q
    return {r["name"] for r in q(f"PRAGMA table_info({table})")}


def _insert(table, row):
    from app.db import ex
    cols = [c for c in row if c in _cols(table)]
    return ex(f"INSERT INTO {table}({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})", tuple(row[c] for c in cols))


# ---------------- pm.py: task delete with subtasks (json_each id list) ----------------
def test_pm_task_delete_removes_subtree_and_links(mods):
    from app.db import q
    PM = mods[0]
    pid = _insert("projects", {"name": "V2720 PM", "status": "Active"})
    parent = _insert("tasks", {"project_id": pid, "wbs": "1", "name": "Parent", "sort": 1})
    child = _insert("tasks", {"project_id": pid, "wbs": "1.1", "name": "Child", "parent_id": parent, "sort": 1})
    grand = _insert("tasks", {"project_id": pid, "wbs": "1.1.1", "name": "Grandchild", "parent_id": child, "sort": 1})
    keep = _insert("tasks", {"project_id": pid, "wbs": "2", "name": "Keep", "sort": 2})
    _insert("pm_deps", {"project_id": pid, "pred_id": child, "succ_id": keep})
    _insert("pm_deps", {"project_id": pid, "pred_id": keep, "succ_id": grand})
    _insert("pm_links", {"project_id": pid, "task_id": grand, "kind": "ticket", "ref_id": 1})
    _insert("raci", {"project_id": pid, "task_id": child, "grp": "PM", "val": "R"})
    _insert("pm_gates", {"task_id": child, "project_id": pid})
    PM.task_delete(parent, u=ADMIN)
    left = {r["id"] for r in q("SELECT id FROM tasks WHERE project_id=?", (pid,))}
    assert left == {keep}
    assert q("SELECT COUNT(*) n FROM pm_deps WHERE project_id=?", (pid,), one=True)["n"] == 0
    assert q("SELECT COUNT(*) n FROM pm_links WHERE task_id=?", (grand,), one=True)["n"] == 0
    assert q("SELECT COUNT(*) n FROM raci WHERE task_id=?", (child,), one=True)["n"] == 0
    assert q("SELECT COUNT(*) n FROM pm_gates WHERE task_id=?", (child,), one=True)["n"] == 0


# ---------------- milestones.py: sources and digests ----------------
def test_milestones_sources(mods):
    MS = mods[1]
    oid = _org("V2720 MS Org")
    a1 = _insert("assets", {"name": "v2720-eol-a", "eol_date": "2027-03-01", "org_id": oid, "status": "up"})
    _insert("assets", {"name": "v2720-eol-retired", "eol_date": "2027-03-02", "org_id": oid, "status": "retired"})
    eol = {x[0]: x for x in MS.source_items("eol")}
    assert a1 in eol and eol[a1][2] == dt.date(2027, 3, 1) and eol[a1][1] == oid
    assert not any(x[3].startswith("End of life: v2720-eol-retired") for x in MS.source_items("eol"))
    from app.db import ex
    c1 = _insert("certs", {"name": "v2720-cert", "not_after": "2027-04-01", "org_id": oid})
    c2 = _insert("certs", {"name": "v2720-cert-quiet", "not_after": "2027-04-02", "org_id": oid})
    # mon_quiet is a TEXT column: the engine's "COALESCE(mon_quiet,0)=0" keeps rows whose flag is NULL
    ex("UPDATE certs SET mon_quiet=NULL WHERE id=?", (c1,)); ex("UPDATE certs SET mon_quiet=1 WHERE id=?", (c2,))
    certs = {x[0] for x in MS.source_items("cert")}
    assert c1 in certs
    if "mon_quiet" in _cols("certs"): assert c2 not in certs
    if "sam_entitlements" in {r for r in _tables()}:
        p = _insert("sam_products", {"name": "v2720 product"})
        e = _insert("sam_entitlements", {"product_id": p, "end_date": "2027-05-01", "po": "PO-2720", "qty": 3, "org_id": oid})
        lic = {x[0]: x for x in MS.source_items("license")}
        assert e in lic and lic[e][2] == dt.date(2027, 5, 1)
        if "org_id" in _cols("sam_entitlements"): assert lic[e][1] == oid


def _tables():
    from app.db import q
    return {r["name"] for r in q("SELECT name FROM sqlite_master WHERE type='table'")}


def test_milestones_digest_supersedes_older_pending_per_org(mods):
    from app.db import q
    MS = mods[1]
    o1 = _org("V2720 Digest Org 1"); o2 = _org("V2720 Digest Org 2")
    def notice(org, obj, due, ms="30"):
        return _insert("ms_notices", {"kind": "contract", "obj_id": obj, "org_id": org, "due_date": due, "milestone": ms, "state": "pending", "created_ts": "2026-12-01 00:00:00", "label": "x"})
    old1 = notice(o1, 90001, "2027-06-01", "60"); new1 = notice(o1, 90001, "2027-06-01"); other1 = notice(o1, 90002, "2027-06-05")
    n_null = notice(None, 90003, "2027-06-09")
    o2n = notice(o2, 90004, "2027-06-01")
    MS.send_digests(today=dt.date(2026, 12, 27), hour=0, now_dt=dt.datetime(2026, 12, 27, 23, 0), fire=lambda *a, **k: None)
    st = {r["id"]: (r["state"], r["digest_id"]) for r in q("SELECT id, state, digest_id FROM ms_notices WHERE id IN (?,?,?,?,?)", (old1, new1, other1, n_null, o2n))}
    assert st[old1][0] == "superseded"
    assert st[new1][0] == "sent" and st[other1][0] == "sent" and st[new1][1] == st[other1][1]
    assert st[n_null][0] == "sent" and st[o2n][0] == "sent"
    assert len({st[new1][1], st[n_null][1], st[o2n][1]}) == 3


# ---------------- compworkspace.py: static framework filters + json_each ----------------
def test_compworkspace_framework_filters_and_numbers(mods):
    CW = mods[2]
    cis = _insert("frameworks", {"key": "cis:v2720", "name": "V2720 CIS Bench", "kind": "cis"})
    stig = _insert("frameworks", {"key": "stig:v2720", "name": "V2720 STIG", "kind": "stig"})
    from app.db import q as _q
    _ex = _q("SELECT id FROM frameworks WHERE key='fips:140-3'", one=True)
    fips = _ex["id"] if _ex else _insert("frameworks", {"key": "fips:140-3", "name": "V2720 FIPS", "kind": "fips"})
    nist = _insert("frameworks", {"key": "nist:800-53r5-v2720", "name": "V2720 NIST", "kind": "nist"})
    assert cis in {f["id"] for f in CW._fw("kind='cis'")} and stig not in {f["id"] for f in CW._fw("kind='cis'")}
    assert stig in {f["id"] for f in CW._fw("kind='stig'")}
    assert fips in {f["id"] for f in CW._fw("key='fips:140-3'")}
    assert nist in {f["id"] for f in CW._fw("key LIKE 'nist:800-53%'")} and cis not in {f["id"] for f in CW._fw("key LIKE 'nist:800-53%'")}
    with pytest.raises(KeyError):
        CW._fw("1=1")
    a1 = _insert("assets", {"name": "v2720-cw-1"}); a2 = _insert("assets", {"name": "v2720-cw-2"}); hidden = _insert("assets", {"name": "v2720-cw-hidden"})
    for a in (a1, a2, hidden): _insert("asset_frameworks", {"asset_id": a, "framework_id": cis})
    ctl = [_insert("fw_controls", {"framework_id": cis, "ctrl_id": f"v2720-{i}", "severity": "high" if i == 0 else "medium"}) for i in range(3)]
    _insert("checklist", {"asset_id": a1, "control_pk": ctl[0], "status": "Open"})
    _insert("checklist", {"asset_id": a1, "control_pk": ctl[1], "status": "NotAFinding"})
    _insert("checklist", {"asset_id": a2, "control_pk": ctl[2], "status": "Not_Applicable"})
    _insert("checklist", {"asset_id": hidden, "control_pk": ctl[0], "status": "Open"})
    fws = [f for f in CW._fw("kind='cis'") if f["id"] == cis]
    n = CW._fw_numbers(ADMIN, fws, {a1, a2}, "assets")
    assert n["imported"] == 1 and n["assets"] == 2 and n["total"] == 6
    assert n["failed"] == 1 and n["passed"] == 1 and n["na"] == 1 and n["cat"][1] == 1
    assert n["assets_with_results"] == 2


# ---------------- opportunity_radar.py: org filter + HTTPS-only opener ----------------
def test_opportunity_radar_org_filter(mods):
    OR = mods[3]
    OR._ensure_schema()
    o1 = _org("V2720 Radar Org 1"); o2 = _org("V2720 Radar Org 2"); o3 = _org("V2720 Radar Org 3")
    ids = {}
    for o in (o1, o2, o3):
        ids[o] = _insert("opp_radar_items", {"org_id": o, "dedup_key": f"v2720-{o}", "title": f"V2720 item {o}", "fit_score": 50, "first_seen": "2026-12-01", "last_seen": "2026-12-01"})
    got = {r["id"] for r in OR.list_radar_items({o1, o2})["records"]}
    assert ids[o1] in got and ids[o2] in got and ids[o3] not in got
    only3 = {r["id"] for r in OR.list_radar_items({o1, o2, o3}, target_org=o3)["records"]}
    assert only3 == {ids[o3]}
    assert OR.list_radar_items(set())["records"] == []


def test_opportunity_radar_https_only(mods, monkeypatch):
    import urllib.request
    OR = mods[3]
    calls = []

    class _Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class _Opener:
        def open(self, req, timeout=None):
            calls.append((req.full_url, timeout))
            return _Resp(b'{"data": {"oppHits": [], "hitCount": 0}, "results": [], "count": 0}')

    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: _Opener())
    for bad in ("file:///etc/hostname", "http://example.com/x", "ftp://example.com/x"):
        with pytest.raises(ValueError):
            OR._https_only_open(urllib.request.Request(bad), 5)
        with pytest.raises(ValueError):
            OR._https_only_open(bad, 5)
    assert calls == []
    with OR._https_only_open(urllib.request.Request("https://example.com/ok"), 7) as r:
        assert r.read().startswith(b"{")
    assert calls == [("https://example.com/ok", 7)]
    # the three live fetch paths go through the helper
    OR.sync_grants_gov_live(1, keyword="cloud", fetch=None, timeout=3)
    OR.sync_federal_register_live(1, term="CMMC", fetch=None, timeout=3)
    OR.lookup_usaspending_live("cloud", timeout=3)
    assert len(calls) == 4 and all(u.startswith("https://") for u, _ in calls)
    src = (ROOT / "app/p4/opportunity_radar.py").read_text()
    assert "urllib.request.urlopen(" not in src


# ---------------- evidencepkg.py: period filters ----------------
def _zip_csv(data, name):
    import csv
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return list(csv.DictReader(io.TextIOWrapper(z.open(name), encoding="utf-8")))


def test_evidencepkg_period_filters(mods):
    EP = mods[4]
    oid = _org("V2720 Evidence Org")
    a = _insert("assets", {"name": "v2720-ep-asset", "org_id": oid})
    for title, start in (("v2720 early", "2026-01-10 09:00:00"), ("v2720 mid", "2026-06-15 09:00:00"), ("v2720 late", "2026-11-20 09:00:00")):
        _insert("changes", {"org_id": oid, "title": title, "start": start, "status": "Closed"})
    for ts in ("2026-01-10 09:00:00", "2026-06-15 09:00:00", "2026-11-20 23:30:00"):
        _insert("cfg_drift", {"asset_id": a, "ts": ts, "status": "open"})
        _insert("cfg_versions", {"asset_id": a, "ts": ts, "sha": "x" + ts[:4]})

    def counts(**kw):
        data, _m, _sha = EP.build(ADMIN, oid, include_artifacts=False, **kw)
        return (len([r for r in _zip_csv(data, "change/changes.csv") if r["title"].startswith("v2720")]),
                len(_zip_csv(data, "change/drift.csv")), len(_zip_csv(data, "change/config-hashes.csv")))

    assert counts() == (3, 3, 3)
    assert counts(since="2026-06-01") == (2, 2, 2)
    assert counts(until="2026-06-30") == (2, 2, 2)
    assert counts(since="2026-06-01", until="2026-11-20") == (2, 2, 2)
    assert counts(since="2026-07-01", until="2026-12-31") == (1, 1, 1)
