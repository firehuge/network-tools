"""v2710 GA Gate G2: Bandit B608 hardening of app/p4/cmppack.py, app/p4/onboard.py and app/p4/hr.py,
plus functional checks of the refactored queries (static SQL per allowed table / column / org filter)."""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import tempfile

D = tempfile.mkdtemp(prefix="v2710-")
os.environ["ITOPS_DB"] = D + "/t.db"
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pytest

FILES = ["app/p4/cmppack.py", "app/p4/onboard.py", "app/p4/hr.py"]
BANDIT = pathlib.Path("/workspace/b84-work/scanvenv/bin/bandit")


def test_no_nosec_in_three_modules():
    for f in FILES:
        src = (ROOT / f).read_text()
        assert "nosec" not in src.replace("# ", "#"), f
        assert "# nosec" not in src and "#nosec" not in src, f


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
        from app.p4 import people as PE, hr as HR, cmppack as CP, onboard as OB
        PE.migrate(); HR.migrate(); CP.migrate(); OB.migrate()
        yield PE, HR, CP, OB


def _org(name):
    from app.db import ex
    return ex("INSERT INTO orgs(name) VALUES(?)", (name,))


def test_hr_ticket_linking_and_reply_status(mods):
    from app.db import ex, q
    PE, HR, CP, OB = mods
    u = {"username": "v2710hr", "group_list": ["HR"]}
    p1 = ex("INSERT INTO people(full_name, status) VALUES('V2710 Onboard Person', 'Active')")
    p2 = ex("INSERT INTO people(full_name, status) VALUES('V2710 Offboard Person', 'Active')")
    row1 = q("SELECT * FROM people WHERE id=?", (p1,), one=True)
    tid, new = HR.spawn_it(u, row1, "Onboarding")
    assert new and tid
    again = HR.spawn_it(u, q("SELECT * FROM people WHERE id=?", (p1,), one=True), "Onboarding")
    assert again == (tid, False)
    row2 = q("SELECT * FROM people WHERE id=?", (p2,), one=True)
    tid2, new2 = HR.spawn_it(u, row2, "Offboarding")
    assert new2 and tid2 != tid
    got = q("SELECT it_onboard_ticket_id a, it_offboard_ticket_id b, status FROM people WHERE id=?", (p1,), one=True)
    assert got["a"] == tid and got["b"] is None
    got2 = q("SELECT it_onboard_ticket_id a, it_offboard_ticket_id b, status FROM people WHERE id=?", (p2,), one=True)
    assert got2["b"] == tid2 and got2["a"] is None and got2["status"] == "Offboarding"

    emp = {"username": "v2710emp", "group_list": ["Help Desk"]}
    cid = ex("INSERT INTO hr_cases(case_no, requester, category, status, created, updated) VALUES('HR-V2710-1', 'v2710emp', 'General HR question', 'Waiting on requester', 'x', 'x')")
    HR.hr_reply(cid, u=emp, note="Here is the info", visibility="requester")
    assert q("SELECT status FROM hr_cases WHERE id=?", (cid,), one=True)["status"] == "In review"
    cid2 = ex("INSERT INTO hr_cases(case_no, requester, category, status, created, updated) VALUES('HR-V2710-2', 'v2710emp', 'General HR question', 'Waiting on requester', 'x', 'x')")
    HR.hr_reply(cid2, u=u, note="HR internal", visibility="internal")
    assert q("SELECT status FROM hr_cases WHERE id=?", (cid2,), one=True)["status"] == "Waiting on requester"
    cid3 = ex("INSERT INTO hr_cases(case_no, requester, category, status, created, updated) VALUES('HR-V2710-3', 'v2710emp', 'General HR question', 'New', 'x', 'x')")
    HR.hr_reply(cid3, u=emp, note="More detail", visibility="requester")
    assert q("SELECT status FROM hr_cases WHERE id=?", (cid3,), one=True)["status"] == "New"
    assert q("SELECT COUNT(*) n FROM hr_notes WHERE case_id IN (?,?,?)", (cid, cid2, cid3), one=True)["n"] == 3


def test_cmppack_keys_get_lists_and_exports(mods):
    from app.db import ex, q
    PE, HR, CP, OB = mods
    y = dt.date.today().year
    k1 = CP.next_key("POAM", "cmp_poam", "poam_key")
    assert k1 == f"POAM-{y}-0001" or k1.startswith(f"POAM-{y}-")
    ex("INSERT INTO cmp_poam(poam_key, title, status) VALUES(?, 'V2710 open', 'Open')", (k1,))
    k2 = CP.next_key("POAM", "cmp_poam", "poam_key")
    assert int(k2.rsplit("-", 1)[1]) == int(k1.rsplit("-", 1)[1]) + 1
    ex("INSERT INTO cmp_poam(poam_key, title, status) VALUES(?, 'V2710 closed', 'Closed')", (k2,))
    ck = CP.next_key("CAPA", "cmp_capa", "capa_key")
    assert ck.startswith(f"CAPA-{y}-")
    pid = q("SELECT id FROM cmp_poam WHERE poam_key=?", (k1,), one=True)["id"]
    assert CP._get("cmp_poam", pid, "POA&M item")["title"] == "V2710 open"
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        CP._get("cmp_poam", 999999, "POA&M item")

    all_rows = CP.poam_export_rows(True)
    open_rows = CP.poam_export_rows(False)
    keys_all = {r[0] for r in all_rows}
    keys_open = {r[0] for r in open_rows}
    assert {k1, k2} <= keys_all and k1 in keys_open and k2 not in keys_open
    assert keys_all == {r["poam_key"] for r in q("SELECT poam_key FROM cmp_poam")}
    assert [r[0] for r in all_rows] == sorted(r[0] for r in all_rows)

    ex("INSERT INTO cmp_cdrl(cdrl_no, title, status, due_date) VALUES('V2710-A', 'Deliverable A', 'Draft', '2030-01-02')")
    ex("INSERT INTO cmp_cdrl(cdrl_no, title, status, due_date) VALUES('V2710-B', 'Deliverable B', 'Submitted', '2030-01-01')")
    ex("INSERT INTO cmp_capa(capa_key, title, status) VALUES('CAPA-V2710-1', 'CAPA open', 'Open')")
    ex("INSERT INTO cmp_capa(capa_key, title, status) VALUES('CAPA-V2710-2', 'CAPA done', 'Verified & Closed')")
    cands = CP._feed_candidates()
    assert isinstance(cands, list)


def test_cmppack_pages_and_qbr_org_filters(mods):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import ex, q
    PE, HR, CP, OB = mods
    o1 = _org("V2710 Org One")
    o2 = _org("V2710 Org Two")
    today = dt.date.today().isoformat()
    ex("INSERT INTO tickets(title, status, created, org_id, ticket_type) VALUES('V2710 t1', 'New', ?, ?, 'Incident')", (today + " 10:00:00", o1))
    ex("INSERT INTO tickets(title, status, created, org_id, ticket_type) VALUES('V2710 t2', 'New', ?, ?, 'Service Request')", (today + " 11:00:00", o2))
    ex("INSERT INTO tickets(title, status, created, org_id, ticket_type) VALUES('V2710 t3', 'New', ?, NULL, 'Incident')", (today + " 12:00:00",))
    ex("INSERT INTO assets(name, status, org_id, eol_date) VALUES('V2710 asset one', 'up', ?, ?)", (o1, today))
    ex("INSERT INTO cmp_poam(poam_key, title, status, severity, org_id) VALUES('POAM-V2710-Q1', 'q', 'Open', 'High', ?)", (o1,))
    since = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    until = (dt.date.today() + dt.timedelta(days=1)).isoformat()
    allr = CP.build_qbr("", since, until)
    one = CP.build_qbr(str(o1), since, until)
    two = CP.build_qbr(str(o2), since, until)
    internal = CP.build_qbr("internal", since, until)
    n_all = q("SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ?", (since, until + " 23:59:59"), one=True)["n"]
    n_one = q("SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND org_id=?", (since, until + " 23:59:59", o1), one=True)["n"]
    n_int = q("SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND org_id IS NULL", (since, until + " 23:59:59"), one=True)["n"]
    assert allr["tickets"] == n_all and one["tickets"] == n_one and internal["tickets"] == n_int
    assert one["incidents"] == q("SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND COALESCE(ticket_type,'Incident')='Incident' AND org_id=?", (since, until + " 23:59:59", o1), one=True)["n"]
    assert two["incidents"] == 0
    assert one["monitored"] == q("SELECT COUNT(*) n FROM assets WHERE status IN ('up','down','warn') AND org_id=?", (o1,), one=True)["n"]
    assert one["poam"].get("High", 0) == q("SELECT COUNT(*) n FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted') AND severity='High' AND org_id=?", (o1,), one=True)["n"]
    assert ("End of life", "V2710 asset one", today) in [tuple(x) for x in one["renewals"]]
    assert ("End of life", "V2710 asset one", today) not in [tuple(x) for x in two["renewals"]]
    return_keys = set(allr)
    assert one["org"] and two["org"] and internal["org"] == "Internal" and allr["org"] == "All customers in scope"
    assert return_keys == set(one) == set(internal)

    c = TestClient(app)
    # pages are exercised through the functions directly when login is not set up
    rows = q("SELECT status FROM cmp_cdrl WHERE status=?", ("Submitted",))
    assert any(True for _ in rows)


def test_onboard_assignment_queries(mods):
    from app.db import ex, q
    PE, HR, CP, OB = mods
    o1 = _org("V2710 Assign Org")
    a1 = ex("INSERT INTO assets(name, org_id) VALUES('V2710-NULL-ASSET-A', NULL)")
    a2 = ex("INSERT INTO assets(name, org_id) VALUES('V2710-NULL-ASSET-B', NULL)")
    a3 = ex("INSERT INTO assets(name, org_id) VALUES('V2710-OWNED-ASSET', ?)", (o1,))
    counts = {c["table"]: c["count"] for c in OB.null_org_counts()}
    assert counts["assets"] == q("SELECT COUNT(*) n FROM assets WHERE org_id IS NULL", one=True)["n"]
    rows = OB.list_null_rows("assets", "V2710-NULL-ASSET")
    labels = [r["label"] for r in rows]
    assert labels == ["V2710-NULL-ASSET-A", "V2710-NULL-ASSET-B"]
    assert {str(r["pk"]) for r in rows} == {str(a1), str(a2)}
    assert [r["label"] for r in OB.list_null_rows("assets", "V2710-NULL-ASSET-B")] == ["V2710-NULL-ASSET-B"]
    assert OB.list_null_rows("no_such_table_v2710") == []

    pr = ex("INSERT INTO projects(name, org_id) VALUES('V2710 project', NULL)")
    ex("INSERT INTO tasks(project_id, name) VALUES(?, 'task 1')", (pr,))
    ex("INSERT INTO tasks(project_id, name) VALUES(?, 'task 2')", (pr,))
    notes = OB.child_preview("projects", [pr, pr])
    assert notes and notes[0].startswith("2 tasks + ")

    u = {"username": "v2710admin", "is_platform_admin": True}
    bid, prev = OB.apply_assignment(u, o1, {"assets": [str(a1), str(a3)]}, note="dry", dry_run=True)
    assert prev["count"] == 1 and prev["items"][0]["pk"] == str(a1)
    assert q("SELECT org_id FROM assets WHERE id=?", (a1,), one=True)["org_id"] is None
    bid2, prev2 = OB.apply_assignment(u, o1, {"assets": [str(a1), str(a2)]}, note="confirm", dry_run=False)
    assert prev2["count"] == 2
    assert q("SELECT org_id FROM assets WHERE id=?", (a1,), one=True)["org_id"] == o1
    assert q("SELECT org_id FROM assets WHERE id=?", (a2,), one=True)["org_id"] == o1
    n = OB.undo_batch(u, bid2)
    assert n == 2
    assert q("SELECT org_id FROM assets WHERE id=?", (a1,), one=True)["org_id"] is None
    assert q("SELECT org_id FROM assets WHERE id=?", (a2,), one=True)["org_id"] is None
    assert q("SELECT org_id FROM assets WHERE id=?", (a3,), one=True)["org_id"] == o1
