"""v2740 GA Gate G2: Bandit B608 hardening of app/p4/ocr.py, app/p4/auditlog.py, app/p4/cmdbsync.py,
app/p4/dcim.py, app/p4/p2p.py and app/p4/people.py (static SQL allowlists and json_each id lists),
plus functional checks of the refactored queries on an isolated temp SQLite DB."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

D = tempfile.mkdtemp(prefix="v2740-")
os.environ["ITOPS_DB"] = D + "/t.db"
os.environ["DATA_DIR"] = D
os.environ["MMIT_OCR_NO_THREAD"] = "1"
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pytest

FILES = ["app/p4/ocr.py", "app/p4/auditlog.py", "app/p4/cmdbsync.py", "app/p4/dcim.py", "app/p4/p2p.py", "app/p4/people.py"]
BANDIT = pathlib.Path("/workspace/b84-work/scanvenv/bin/bandit")
ADMIN = {"username": "v2740admin", "group_list": ["Network", "Server", "ISSO", "Admin"], "is_platform_admin": True, "is_admin": True}


def test_no_nosec_in_six_modules():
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
    assert not data.get("errors"), data.get("errors")


@pytest.fixture(scope="module")
def mods():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app):
        from app.p4 import ocr, auditlog, cmdbsync, dcim, p2p, people
        for m in (ocr, auditlog, cmdbsync, dcim, p2p, people):
            if hasattr(m, "migrate"):
                try: m.migrate()
                except Exception: pass
        yield {"ocr": ocr, "auditlog": auditlog, "cmdbsync": cmdbsync, "dcim": dcim, "p2p": p2p, "people": people}


def _cols(table):
    from app.db import q
    return {r["name"] for r in q(f"PRAGMA table_info({table})")}


def _insert(table, row):
    from app.db import ex
    cols = [c for c in row if c in _cols(table)]
    return ex(f"INSERT INTO {table}({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})", tuple(row[c] for c in cols))


# ---------------- ocr.py ----------------
def test_ocr_texts_and_visible_rows(mods):
    from app.db import ex
    O = mods["ocr"]
    aid = _insert("assets", {"name": "v2740-ocr-asset"})
    r1 = _insert("ocr_results", {"src_kind": "item", "src_id": 7001, "asset_id": aid, "result_id": 4242, "state": "done"})
    r2 = _insert("ocr_results", {"src_kind": "stv", "src_id": 7002, "asset_id": aid, "control_pk": 77, "state": "done"})
    r3 = _insert("ocr_results", {"src_kind": "stv", "src_id": 7003, "asset_id": aid, "control_pk": 78, "state": "done"})
    r4 = _insert("ocr_results", {"src_kind": "item", "src_id": 7004, "asset_id": aid, "result_id": 4242, "state": "superseded"})
    for oid, txt in ((r1, "alpha text"), (r2, "bravo text"), (r3, "charlie text")):
        ex("INSERT OR REPLACE INTO ocr_text(ocr_id,text) VALUES(?,?)", (oid, txt))
    got = O._texts("o.result_id=?", (4242,))
    assert [t["id"] for t in got] == [r1] and got[0]["text"] == "alpha text" and got[0]["item_id"] == 7001
    got = O._texts("o.src_kind='stv' AND o.asset_id=? AND o.control_pk=?", (aid, 77))
    assert [t["id"] for t in got] == [r2] and got[0]["text"] == "bravo text"
    with pytest.raises(KeyError):
        O._texts("1=1", ())
    vis = [r["id"] for r in O._vis_rows()]
    assert r4 not in vis and {r1, r2, r3} <= set(vis)
    assert vis == sorted(vis, reverse=True)
    assert all(r["asset"] == "v2740-ocr-asset" for r in O._vis_rows() if r["id"] in (r1, r2, r3))
    assert len(O._vis_rows(limit=1)) == 1


def test_ocr_field_update_statements_write_every_field(mods):
    from app.db import q
    O = mods["ocr"]
    aid = _insert("assets", {"name": "v2740-ocr-fields"})
    keys = ["mime", "method", "engine", "engine_version", "lang", "pages", "chars", "mean_conf", "pii", "reason"]
    a = _insert("ocr_results", {"src_kind": "item", "src_id": 7101, "asset_id": aid, "state": "queued"})
    vals = ["image/png", "ocr", "tess", "9.9", "eng", 2, 11, 88.5, None, "blank"]
    from app.db import ex
    ex(O._FIELDS_EMPTY_SQL, ("2026-12-27 01:00:00", *vals, a))
    row = q("SELECT * FROM ocr_results WHERE id=?", (a,), one=True)
    assert row["state"] == "empty" and row["done_ts"] == "2026-12-27 01:00:00"
    assert [row[k] for k in keys] == vals
    b = _insert("ocr_results", {"src_kind": "item", "src_id": 7102, "asset_id": aid, "state": "queued"})
    vals2 = ["text/plain", "pdf", "pdftotext", "1.0", None, 1, 20, None, "x", None]
    ex(O._FIELDS_DONE_SQL, (555, "abc123", "2026-12-27 02:00:00", *vals2, b))
    row = q("SELECT * FROM ocr_results WHERE id=?", (b,), one=True)
    assert row["state"] == "done" and row["derived_id"] == 555 and row["text_sha256"] == "abc123"
    assert [row[k] for k in keys] == vals2


# ---------------- auditlog.py ----------------
def test_auditlog_seal_and_verify_chain(mods):
    from app.db import ex, q
    A = mods["auditlog"]
    A.seal()
    ids = [ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", ("2026-12-27 03:00:00", "v2740u", f"v2740 action {i}")) for i in range(3)]
    assert A.seal() >= 3
    rows = q(f"SELECT id, hash, chain_v FROM audit WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id", tuple(ids))
    assert all(r["hash"] for r in rows) and all(r["chain_v"] == 2 for r in rows)
    v = A.verify()
    assert v["ok"] is True and v["first_bad_row"] is None and v["rows_checked"] >= 3
    again = A.verify()
    assert again["ok"] is True and again["head"]["id"] >= ids[-1]
    assert A.seal() == 0


def test_auditlog_visible_who_json_each(mods):
    from app.db import ex
    A = mods["auditlog"]
    o1 = _insert("orgs", {"name": "V2740 Org One"}); o2 = _insert("orgs", {"name": "V2740 Org Two"}); o3 = _insert("orgs", {"name": "V2740 Org Three"})
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('v2740scoped','x','S','s@x.invalid','Server',0)")
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('v2740admin','x','A','a@x.invalid','Admin',1)")
    for un, oid in (("v2740scoped", o1), ("v2740peer", o1), ("v2740peer2", o2), ("v2740other", o3)):
        ex("INSERT OR IGNORE INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, oid, "viewer"))
    assert A._visible_who({"username": "v2740admin", "is_platform_admin": True}) is None
    names = A._visible_who({"username": "v2740scoped", "is_platform_admin": False})
    assert "v2740scoped" in names and "v2740peer" in names
    assert "v2740other" not in names
    assert A._visible_who({"username": "v2740nobody", "is_platform_admin": False}) == {"v2740nobody"}


# ---------------- cmdbsync.py ----------------
def test_cmdbsync_set_field_static_columns(mods):
    from app.db import q
    from app.db import ex
    S = mods["cmdbsync"]
    aid = _insert("assets", {"name": "v2740-cmdb"})
    for f, v in (("ip", "192.0.2.10"), ("model", "M1"), ("os_version", "1.2"), ("serial", "SN1")):
        assert S.set_field(aid, f, v, "api")[0] == "changed"
        assert q("SELECT * FROM assets WHERE id=?", (aid,), one=True)[f] == v
    assert S.set_field(aid, "serial", "SN1", "api")[0] == "same"
    ex("UPDATE assets SET model=? WHERE id=?", ("HANDTYPED", aid))   # manual edit differs from the automation-written value
    st, cur = S.set_field(aid, "model", "MANUAL", "ssh")
    assert st == "kept" and cur == "HANDTYPED"
    assert q("SELECT model FROM assets WHERE id=?", (aid,), one=True)["model"] == "HANDTYPED"
    assert S.set_field(aid, "model", "M2", "ssh", overwrite=True)[0] == "changed"
    assert S.set_field(aid, "serial", "unknown", "api", True)[0] == "same"
    assert q("SELECT serial FROM assets WHERE id=?", (aid,), one=True)["serial"] == "SN1"
    assert S.set_field(999999, "ip", "192.0.2.11", "api")[0] == "same"
    with pytest.raises(ValueError):
        S.set_field(aid, "name", "x", "api")


def test_cmdbsync_run_counters(mods):
    from app.db import q
    S = mods["cmdbsync"]
    rid = _insert("cmdb_sync_runs", {"started": "2026-12-27 00:00:00", "status": "running"})
    for st in ("updated", "updated", "queued", "unchanged", "skipped", "error", "bogus"):
        S._add(rid, {"id": 1, "name": "a"}, "api", st, [], "", 1)
    r = q("SELECT * FROM cmdb_sync_runs WHERE id=?", (rid,), one=True)
    assert (r["updated"], r["queued"], r["unchanged"], r["skipped"], r["errors"]) == (2, 1, 1, 1, 1)
    assert q("SELECT COUNT(*) n FROM cmdb_sync_results WHERE run_id=?", (rid,), one=True)["n"] == 7


# ---------------- dcim.py ----------------
def test_dcim_delete_static_tables(mods):
    from app.db import q
    DC = mods["dcim"]
    site = _insert("dcim_sites", {"name": "V2740 Site"})
    room = _insert("dcim_rooms", {"site_id": site, "name": "R1"})
    row = _insert("dcim_rows", {"room_id": room, "name": "Row1"})
    rack = _insert("dcim_racks", {"row_id": row, "name": "Rack1"})
    mount = _insert("dcim_mounts", {"rack_id": rack, "label": "m1", "u_start": 1})
    for what, oid in (("site", site), ("room", room), ("row", row), ("rack", rack)):
        resp = DC.dcim_del(what, oid, u=ADMIN)
        assert resp.status_code == 303 and "not%20empty" in resp.headers["location"], (what, resp.headers["location"])
    DC.dcim_del("rack", rack, u=ADMIN)  # still blocked while mounted
    from app.db import ex
    ex("DELETE FROM dcim_mounts WHERE id=?", (mount,))
    for what, oid, table in (("rack", rack, "dcim_racks"), ("row", row, "dcim_rows"), ("room", room, "dcim_rooms"), ("site", site, "dcim_sites")):
        resp = DC.dcim_del(what, oid, u=ADMIN)
        assert resp.status_code == 303 and resp.headers["location"].endswith("msg=Deleted"), (what, resp.headers["location"])
        assert q(f"SELECT 1 FROM {table} WHERE id=?", (oid,)) == []
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as e:
        DC.dcim_del("rack", rack, u=ADMIN)
    assert e.value.status_code == 404
    with pytest.raises(HTTPException) as e:
        DC.dcim_del("mount", 1, u=ADMIN)
    assert e.value.status_code == 400


# ---------------- p2p.py ----------------
def test_p2p_budget_rollup_fy_filter(mods):
    P = mods["p2p"]
    a = _insert("fin_budget_lines", {"fy": 2031, "cost_center": "CC-B", "amount": 100})
    b = _insert("fin_budget_lines", {"fy": 2031, "cost_center": "CC-A", "amount": 200})
    c = _insert("fin_budget_lines", {"fy": 2032, "cost_center": "CC-A", "amount": 300})
    ids31 = [x["line"]["id"] for x in P.budget_rollup(2031)]
    assert ids31 == [b, a]
    allids = [x["line"]["id"] for x in P.budget_rollup()]
    assert {a, b, c} <= set(allids)
    fys = [x["line"]["fy"] for x in P.budget_rollup()]
    assert fys == sorted(fys)
    assert [x["line"]["id"] for x in P.budget_rollup(2032)] == [c]
    assert P.budget_rollup(2099) == []


# ---------------- people.py ----------------
def test_people_hardware_key_counts(mods):
    P = mods["people"]
    a1 = _insert("assets", {"name": "v2740-zeta", "assigned_to": " V2740Login ", "lifecycle_state": "Assigned"})
    a2 = _insert("assets", {"name": "v2740-alpha", "assigned_to": "v2740 person", "lifecycle_state": "Assigned"})
    a3 = _insert("assets", {"name": "v2740-mid", "assigned_to": "v2740@x.invalid", "lifecycle_state": "Assigned"})
    a4 = _insert("assets", {"name": "v2740-stock", "assigned_to": "v2740login", "lifecycle_state": "In stock"})
    one = [r["id"] for r in P.hardware({"username": "v2740login"})]
    assert one == [a1]
    two = [r["id"] for r in P.hardware({"username": "v2740login", "full_name": "V2740 Person"})]
    assert two == [a2, a1]
    three = [r["id"] for r in P.hardware({"username": "v2740login", "full_name": "V2740 Person", "work_email": "V2740@x.invalid"})]
    assert three == [a2, a3, a1] and a4 not in three
    assert P.hardware({}) == []
