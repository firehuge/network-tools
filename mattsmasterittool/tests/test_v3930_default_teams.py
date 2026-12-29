"""Default directory teams remain unique across single-organization adoption and restarts."""
import atexit, json, os, pathlib, shutil, sys, tempfile

D = tempfile.mkdtemp(prefix="mmit-default-teams-")
atexit.register(shutil.rmtree, D, ignore_errors=True)
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
os.environ.pop("MMIT_E2E", None)
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient
from app.main import app
from app.db import conn, ex


def main():
    with TestClient(app):
        run()


def run():
    from app.p4 import people, tenancy as ten

    raw = ten.q_raw
    teams = lambda: raw("SELECT * FROM teams ORDER BY id")
    audits = lambda: raw("SELECT * FROM audit WHERE action LIKE 'people: default team cleanup removed %' ORDER BY id")

    def reset():
        with conn() as c:
            c.execute("DELETE FROM team_members")
            c.execute("DELETE FROM team_test_links")
            c.execute("DELETE FROM saved_views")
            c.execute("DELETE FROM teams")

    def get(name, oid):
        if oid is None:
            return raw("SELECT * FROM teams WHERE name=? AND org_id IS NULL", (name,))[0]
        return raw("SELECT * FROM teams WHERE name=? AND org_id=?", (name, oid))[0]

    def legacy(oid, name):
        d = people._team_default(name, dict(people.SEED_TEAMS)[name])
        return ex("INSERT INTO teams(org_id,name,kind,role_group,queue_name,description) VALUES(?,?,?,?,?,?)",
                  (oid, name, d["kind"], d["role_group"], d["queue_name"], d["description"]))

    with conn() as c:
        c.execute("CREATE TABLE team_test_links(id INTEGER PRIMARY KEY, team_id INTEGER)")
    reset()
    people.migrate()
    assert len(teams()) == 6 and all(t["org_id"] is None for t in teams())
    did = ten.ensure_default_org()
    initial = teams()
    for _ in range(4):
        people.migrate()
        ten.ensure_default_org()
    assert teams() == initial and len(initial) == 6
    assert all(t["org_id"] == did for t in teams())
    assert not audits()

    # Recreate the duplicates left by the old migration.
    for n, _ in people.SEED_TEAMS:
        legacy(None, n)
    assert len(teams()) == 12

    p1 = ex("INSERT INTO people(org_id,full_name) VALUES(?,?)", (did, "Test Person One"))
    p2 = ex("INSERT INTO people(org_id,full_name) VALUES(?,?)", (did, "Test Person Two"))

    # Referenced duplicate is kept even when it is the newer, unadopted row.
    old_fin = get("Finance", did)["id"]
    new_fin = get("Finance", None)["id"]
    # A customized duplicate wins over a referenced default.
    old_net = get("Network", did)["id"]
    custom_net = get("Network", None)["id"]
    ex("UPDATE teams SET description=?, lead_person_id=? WHERE id=?", ("Custom network team", p2, custom_net))
    # Two different customized teams must both survive.
    custom_a = get("ISSO", did)["id"]
    custom_b = get("ISSO", None)["id"]
    ex("UPDATE teams SET description=? WHERE id=?", ("Custom security team one", custom_a))
    ex("UPDATE teams SET active=0 WHERE id=?", (custom_b,))
    isso_before = [get("ISSO", did), get("ISSO", None)]

    with conn() as c:
        c.executemany("INSERT INTO team_members(team_id,person_id,member_role,ts) VALUES(?,?,?,?)", [
            (new_fin, p1, "Member", "2026-01-01"),
            (new_fin, p2, "Lead", "2026-01-01"),
            (old_fin, p1, "Backup", "2026-01-01"),
            (old_net, p1, "Lead", "2026-01-01"),
            (custom_net, p2, "Member", "2026-01-01"),
        ])
        c.executemany("INSERT INTO team_test_links(team_id) VALUES(?)", [(old_fin,), (old_net,), (custom_a,), (custom_b,)])
        c.execute("INSERT INTO saved_views(page,name,query,owner,shared,org_id,ts) VALUES(?,?,?,?,0,?,?)",
                  ("/people", "Test view", f"team={old_net}&view=directory", "operator1", did, "2026-01-01"))
        c.execute("INSERT INTO saved_views(page,name,query,owner,shared,org_id,ts) VALUES(?,?,?,?,0,?,?)",
                  ("/people", "Test finance view", f"team={new_fin}", "operator1", did, "2026-01-01"))

    ticket = ex("INSERT INTO tickets(title,status,priority,group_name,org_id) VALUES(?,?,?,?,?)",
                ("Test ticket", "New", "P3", "Finance", did))
    schedule = ex("INSERT INTO oncall_schedules(name,group_name,org_id) VALUES(?,?,?)", ("Test schedule", "Finance", did))
    route = ex("INSERT INTO notify_routes(name,match_team,org_id) VALUES(?,?,?)", ("Test route", "Finance", did))
    named_before = (
        raw("SELECT * FROM tickets WHERE id=?", (ticket,)),
        raw("SELECT * FROM oncall_schedules WHERE id=?", (schedule,)),
        raw("SELECT * FROM notify_routes WHERE id=?", (route,)),
    )

    # The older Finance row has one reference and the newer one has two.
    people.migrate()
    assert len(teams()) == 7, teams()  # six teams plus the second customized ISSO team
    assert get("Finance", did)["id"] == new_fin
    net = get("Network", did)
    assert net["id"] == custom_net and net["description"] == "Custom network team" and net["lead_person_id"] == p2
    assert [get("ISSO", did), get("ISSO", None)] == isso_before

    members = raw("SELECT team_id,person_id,member_role FROM team_members ORDER BY team_id,person_id")
    assert members == sorted([
        {"team_id": new_fin, "person_id": p1, "member_role": "Backup"},
        {"team_id": new_fin, "person_id": p2, "member_role": "Lead"},
        {"team_id": custom_net, "person_id": p1, "member_role": "Lead"},
        {"team_id": custom_net, "person_id": p2, "member_role": "Member"},
    ], key=lambda m: (m["team_id"], m["person_id"])), members
    assert [r["team_id"] for r in raw("SELECT team_id FROM team_test_links ORDER BY id")] == [new_fin, custom_net, custom_a, custom_b]
    assert [r["query"] for r in raw("SELECT query FROM saved_views ORDER BY id")] == [f"team={custom_net}&view=directory", f"team={new_fin}"]
    assert named_before == (
        raw("SELECT * FROM tickets WHERE id=?", (ticket,)),
        raw("SELECT * FROM oncall_schedules WHERE id=?", (schedule,)),
        raw("SELECT * FROM notify_routes WHERE id=?", (route,)),
    )
    assert len(audits()) == 1
    recorded = json.loads(audits()[0]["action"].split("duplicate teams; ", 1)[1])
    assert len(recorded) == 5
    assert {r["removed"]["id"] for r in recorded} >= {old_fin, old_net}

    before = teams(), audits()
    for _ in range(3):
        people.migrate()
    assert (teams(), audits()) == before

    # Multiple organizations: never merge any teams, including same-named global ones.
    other = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,NULL,?)", ("Test Organization Two", "2026-01-01"))
    legacy(other, "Server")
    legacy(None, "Server")
    multi = teams()
    people.migrate()
    # Multi-tenant installs receive one stable global set without merging existing teams.
    for t in multi:
        assert t in teams()
    assert len(teams()) == len(multi) + 4  # Server and ISSO already had global rows
    multi = teams()
    assert ten.ensure_default_org() is None
    for _ in range(2):
        people.migrate()
    assert len([t for t in teams() if t["name"] == "Finance" and t["org_id"] is None]) == 1
    for t in multi:
        assert t in teams()
    assert len(audits()) == 1

    # A failure while moving references rolls back the whole cleanup and its audit.
    reset()
    ex("DELETE FROM orgs WHERE id=?", (other,))
    people.migrate()
    ten.ensure_default_org()
    fin = get("Finance", did)["id"]
    dup = legacy(None, "Finance")
    ex("INSERT INTO team_test_links(team_id) VALUES(?)", (dup,))
    ex("INSERT INTO team_test_links(team_id) VALUES(?)", (fin,))
    ex("INSERT INTO team_test_links(team_id) VALUES(?)", (fin,))
    with conn() as c:
        c.execute("CREATE TRIGGER team_test_fail BEFORE DELETE ON teams BEGIN SELECT RAISE(ABORT, 'test failure'); END")
    state = teams(), raw("SELECT * FROM team_test_links ORDER BY id"), audits()
    try:
        people.migrate()
    except Exception as e:
        assert "test failure" in str(e), e
    else:
        raise AssertionError("Expected cleanup to fail")
    assert (teams(), raw("SELECT * FROM team_test_links ORDER BY id"), audits()) == state
    with conn() as c:
        c.execute("DROP TRIGGER team_test_fail")
    people.migrate()
    assert len(teams()) == 6 and len(audits()) == 2
    print("PASS default teams: adoption, reference transfer, customization, tenant isolation and rollback")


if __name__ == "__main__":
    main()
