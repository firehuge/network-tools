"""Default monitoring thresholds remain single across organization adoption, and duplicate cleanup preserves user edits."""
import atexit, json, os, pathlib, shutil, sys, tempfile

D = tempfile.mkdtemp(prefix="mmit-thresholds-")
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

ADMIN = {"username": "operator1", "is_platform_admin": True}


def main():
    with TestClient(app) as client:
        run(client)


def run(client):
    from app.p4 import monv2 as mv, tenancy as ten

    rows = lambda: ten.q_raw("SELECT * FROM mon_thresholds ORDER BY id")
    audits = lambda: ten.q_raw("SELECT * FROM audit WHERE action LIKE 'monitoring threshold cleanup removed %' ORDER BY id")

    def clear():
        with conn() as c:
            c.execute("DELETE FROM mon_thresholds")

    def add(metric="cpu", oid=None, aid=None, warn=90, crit=95, who="system", ts="2026-01-01 00:00:00"):
        with conn() as c:
            return c.execute(
                "INSERT INTO mon_thresholds(org_id, asset_id, metric, warn, crit, consecutive, enabled, page, who, ts) VALUES(?,?,?,?,?,1,1,0,?,?)",
                (oid, aid, metric, warn, crit, who, ts)).lastrowid

    def seed68():
        clear()
        with conn() as c:
            c.executemany(
                "INSERT INTO mon_thresholds(org_id, asset_id, metric, warn, crit, consecutive, enabled, page, who, ts) VALUES(?,NULL,?,?,?,?,1,?,'system','2026-01-01 00:00:00')",
                [(did, m, w, cr, n, 1 if m == "device_down" else 0)
                 for _ in range(68) for m, (w, cr, n) in sorted(mv.DEFAULTS.items())])

    clear()
    mv.migrate()
    assert len(rows()) == 6 and all(r["org_id"] is None for r in rows())
    did = ten.ensure_default_org()
    assert did
    aid = ex("INSERT INTO assets(name,type,ip,status,demo,org_id) VALUES('test-host','Server','192.0.2.10','up',0,?)", (did,))
    aid2 = ex("INSERT INTO assets(name,type,ip,status,demo,org_id) VALUES('test-host-2','Server','198.51.100.11','up',0,?)", (did,))
    a = {"id": aid, "org_id": did}
    plain = {"id": aid2, "org_id": did}

    for _ in range(4):
        ten.ensure_default_org()
        mv.migrate()
        assert len(rows()) == 6, rows()
        assert all(r["org_id"] == did and r["asset_id"] is None for r in rows())
    assert not audits()

    custom = mv.save_rule(ADMIN, "cpu", "60", "70", "1", True, False, str(did), "")
    for _ in range(3):
        mv.migrate()
        ten.ensure_default_org()
    assert len(rows()) == 6
    assert mv.rule_for(plain, "cpu")["id"] == custom and mv.rule_for(plain, "cpu")["warn"] == 60

    clear()
    seed68()
    assert len(rows()) == 408
    mv.migrate()
    cleaned = rows()
    assert len(cleaned) == 6 and {r["metric"] for r in cleaned} == set(mv.DEFAULTS)
    assert len(audits()) == 1 and "402" in audits()[0]["action"]
    before_audits = audits()
    mv.migrate()
    assert rows() == cleaned and audits() == before_audits

    # User edits win even when many newer system defaults exist.
    seed68()
    cpu = [r for r in rows() if r["metric"] == "cpu"]
    older, latest, tied = cpu[0]["id"], cpu[2]["id"], cpu[1]["id"]
    with conn() as c:
        for rid, warn, ts in (
            (older, 40, "2026-01-02 00:00:00"),
            (latest, 55, "2026-01-03 00:00:00"),
            (tied, 50, "2026-01-03 00:00:00"),
        ):
            c.execute("UPDATE mon_thresholds SET warn=?, crit=80, who=?, ts=? WHERE id=?", (warn, "operator1", ts, rid))
    # Add rules for separate organizations, assets and global scope.
    other = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Test Organization Two', NULL, '2026-01-01')")
    separate = [
        add("cpu", other, None, 61, 81, "operator2", "2026-01-04 00:00:00"),
        add("cpu", did, aid, 62, 82, "operator2", "2026-01-04 00:00:00"),
        add("cpu", did, aid2, 63, 83, "system"),
        add("cpu", None, None, 64, 84, "operator2", "2026-01-04 00:00:00"),
        add("cpu", None, aid2, 65, 85, "system"),
    ]
    before_separate = [r for r in rows() if r["id"] in separate]

    # Before cleanup, reading and saving agree on the effective rule.
    assert mv.rule_for({"id": -1, "org_id": did}, "cpu")["id"] == latest
    saved = mv.save_rule(ADMIN, "mem", "45", "75", "1", True, False, str(did), "")
    assert mv.rule_for(plain, "mem")["id"] == saved and mv.rule_for(plain, "mem")["warn"] == 45

    n_audits = len(audits())
    mv.migrate()
    current = rows()
    assert [r for r in current if r["id"] in separate] == before_separate
    main_cpu = [r for r in current if r["metric"] == "cpu" and r["org_id"] == did and r["asset_id"] is None]
    assert len(main_cpu) == 1 and main_cpu[0]["id"] == latest and main_cpu[0]["warn"] == 55, main_cpu
    assert len(current) == 6 + len(separate), current
    new_audits = audits()[n_audits:]
    assert len(new_audits) == 1, new_audits
    recorded = json.loads(new_audits[0]["action"].split("differed: ", 1)[1])
    assert {r["id"] for r in recorded} == {older, tied}, recorded
    assert {r["warn"] for r in recorded} == {40, 50}
    assert all(r["kept_id"] == latest for r in recorded)

    before_audits = audits()
    mv.migrate()
    assert rows() == current and audits() == before_audits

    # Restore single-team mode and verify the retained user rule survives further restarts.
    with conn() as c:
        c.execute("DELETE FROM mon_thresholds WHERE id IN (?,?,?)", (separate[0], separate[3], separate[4]))
        c.execute("DELETE FROM orgs WHERE id=?", (other,))
    for _ in range(3):
        ten.ensure_default_org()
        mv.migrate()
    assert len(rows()) == 8, rows()
    assert mv.rule_for({"id": -1, "org_id": did}, "cpu")["id"] == latest
    assert mv.rule_for(a, "cpu")["id"] == separate[1]

    # All scopes can be saved and read consistently, including global and asset scopes.
    asset_saved = mv.save_rule(ADMIN, "cpu", "66", "86", "1", True, False, "", str(aid))
    assert asset_saved == separate[1] == mv.rule_for(a, "cpu")["id"]
    global_saved = mv.save_rule(ADMIN, "disk", "67", "87", "1", True, False, "", "")
    assert mv.rule_for({"id": -1, "org_id": None}, "disk")["id"] == global_saved
    assert mv.save_rule(ADMIN, "disk", "68", "88", "1", True, False, "", "") == global_saved

    # An install that becomes multi-tenant still receives one stable set of global defaults.
    clear()
    mv.migrate()
    ten.ensure_default_org()
    other = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Test Organization Two', NULL, '2026-01-01')")
    for _ in range(3):
        assert ten.ensure_default_org() is None
        mv.migrate()
        assert len(rows()) == 12, rows()
        assert len([r for r in rows() if r["org_id"] is None]) == 6
    clear()
    mv.migrate()
    assert len(rows()) == 6 and all(r["org_id"] is None for r in rows())
    org_saved = mv.save_rule(ADMIN, "cpu", "30", "40", "1", True, False, str(other), "")
    assert mv.rule_for({"id": -1, "org_id": other}, "cpu")["id"] == org_saved
    assert mv.rule_for({"id": -1, "org_id": did}, "cpu")["warn"] == 90
    print("PASS monitoring thresholds: adoption, duplicate cleanup, saved rules and separate scopes")


if __name__ == "__main__":
    main()
