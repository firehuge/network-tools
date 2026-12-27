"""v2790 GA Gate G2: Bandit Medium hardening across 7 Admin/Enterprise modules."""
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    "app/p4/licenses.py",
    "app/p4/oncall.py",
    "app/p4/kb.py",
    "app/p4/tenancy.py",
    "app/p4/custdir.py",
    "app/p4/siteinfo.py",
    "app/p4/selfbackup.py",
]


def test_v2790_zero_nosec_and_zero_bandit_med_high():
    for rel in TARGETS:
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert "nosec" not in src.lower(), f"forbidden suppression comment in {rel}"
    bandit_bin = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if bandit_bin.exists():
        proc = subprocess.run(
            [str(bandit_bin), "-q", "-ll", "-f", "json", *TARGETS],
            cwd=str(ROOT), capture_output=True, text=True,
        )
        results = json.loads(proc.stdout or "{}").get("results", [])
        assert results == [], f"Bandit findings remain: {results}"


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    d = tmp_path_factory.mktemp("v2790")
    mp = pytest.MonkeyPatch()
    mp.setenv("ITOPS_DB", str(d / "v2790.db"))
    mp.setenv("DATA_DIR", str(d))
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        mp.setenv(k, "0")
    sys.path.insert(0, str(ROOT))
    import app.main  # noqa: F401  load the app in its normal order
    from app import db
    db.init()
    yield db
    mp.undo()


def test_v2790_kb_markdown_output_unchanged_and_escaped(appmod):
    from markupsafe import Markup
    from app.p4 import kb
    src = "# Title\n\n- [x] step **bold**\n- item <script>alert(1)</script>\n\n> quote\n\n```\n<b>raw</b>\n```\n[link](https://example.test/a) #ticket-5"
    out = kb.md(src, step_boxes=True)
    assert isinstance(out, Markup)
    assert hasattr(out, "__html__")
    s = str(out)
    assert "<script>" not in s and "&lt;script&gt;alert(1)&lt;/script&gt;" in s
    assert "&lt;b&gt;raw&lt;/b&gt;" in s
    assert "<h2>Title</h2>" in s and "<b>bold</b>" in s and "<blockquote>quote</blockquote>" in s
    assert 'href="https://example.test/a"' in s
    assert str(kb.md("")) == ""


def test_v2790_tenancy_rewrite_matches_previous_output(appmod):
    from app.p4 import tenancy as ten
    cond_for = dict(ten.tables())
    assert "dcim_cables" in cond_for
    mv = ("(asset_id IS NOT NULL AND asset_id IN (SELECT id FROM main.assets WHERE in_scope(org_id))"
          " OR (asset_id IS NULL AND (org_id IS NULL OR in_scope(org_id))))")
    assert cond_for["dcim_cables"] == (f"(a_mount IN (SELECT id FROM main.dcim_mounts WHERE {mv})"
                                       f" AND b_mount IN (SELECT id FROM main.dcim_mounts WHERE {mv}))")

    def old_rewrite(sql, cf):
        def sub(m):
            t, alias = m.group(2), m.group(4)
            return f"{m.group(1)} (SELECT * FROM main.{t} WHERE {cf[t]}) AS {alias or t}"
        names = "|".join(map(re.escape, cf))
        return re.sub(rf"(?<![\w.])(FROM|JOIN)\s+({names})(?![\w(])(\s+(?:AS\s+)?(?!{ten.KW})([A-Za-z_]\w*))?", sub, sql, flags=re.I)

    samples = [
        "SELECT * FROM assets WHERE id=?",
        "SELECT a.name FROM assets a JOIN tickets t ON t.asset_id=a.id",
        "select * from dcim_cables c left join dcim_mounts m on m.id=c.a_mount order by c.id",
        "SELECT COUNT(*) FROM tickets",
        "UPDATE assets SET name=? WHERE id=?",
        "SELECT * FROM main.assets",
    ]
    for s in samples:
        assert ten.rewrite(s, cond_for) == old_rewrite(s, cond_for), s
    assert "SELECT * FROM main.assets WHERE" in ten.rewrite("SELECT * FROM assets", cond_for)


def test_v2790_tenancy_vendors_rebuild_preserves_rows(appmod, tmp_path):
    from app.p4 import tenancy as ten
    db = appmod
    with db.conn() as c:
        before = [tuple(r) for r in c.execute("SELECT id, name, org_id FROM vendors ORDER BY id")]
        c.execute("ALTER TABLE vendors RENAME TO vendors_v2790_saved")
        c.execute("CREATE TABLE vendors(id INTEGER PRIMARY KEY, name TEXT UNIQUE, portal_url TEXT, phone TEXT, email TEXT, notes TEXT)")
        c.execute("INSERT INTO vendors(id, name, phone) VALUES(901, 'Vendor One', '555-0101')")
        c.execute("INSERT INTO vendors(id, name, phone) VALUES(902, 'Vendor Two', NULL)")
    try:
        ten._vendors_per_org_unique()
        with db.conn() as c:
            cols = [r[1] for r in c.execute("PRAGMA table_info(vendors)")]
            assert "org_id" in cols and "account_id" in cols
            rows = [tuple(r) for r in c.execute("SELECT id, name, phone, org_id, account_id FROM vendors ORDER BY id")]
            assert rows == [(901, "Vendor One", "555-0101", None, None), (902, "Vendor Two", None, None, None)]
            sql = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='vendors'").fetchone()[0]
            assert "UNIQUE" not in sql.upper()
        ten._vendors_per_org_unique()  # idempotent
    finally:
        with db.conn() as c:
            c.execute("DROP TABLE vendors")
            c.execute("ALTER TABLE vendors_v2790_saved RENAME TO vendors")
            after = [tuple(r) for r in c.execute("SELECT id, name, org_id FROM vendors ORDER BY id")]
        assert after == before


def test_v2790_custdir_list_contacts_filters(appmod):
    from app.p4 import custdir
    db = appmod
    custdir.migrate()
    with db.conn() as c:
        o1 = c.execute("INSERT INTO orgs(name, parent_id, ts) VALUES('Org Alpha', NULL, datetime('now'))").lastrowid
        o2 = c.execute("INSERT INTO orgs(name, parent_id, ts) VALUES('Org Beta', NULL, datetime('now'))").lastrowid
        ids = {}
        for key, org, name, email, active in (
            ("a1", o1, "Alice Alpha", "alice@example.test", 1),
            ("a2", o1, "Aaron Alpha", "aaron@example.test", 0),
            ("b1", o2, "Bob Beta", "bob@example.test", 1),
            ("g1", None, "Gina Global", "gina@example.test", 1),
        ):
            ids[key] = c.execute("INSERT INTO customer_contacts(org_id, name, email, active) VALUES(?,?,?,?)", (org, name, email, active)).lastrowid
        rid = c.execute("SELECT id FROM contact_role_defs WHERE org_id IS NULL LIMIT 1").fetchone()
        rname = c.execute("SELECT name FROM contact_role_defs WHERE id=?", (rid[0],)).fetchone()[0]
        c.execute("INSERT INTO customer_contact_roles(contact_id, role_id, is_primary) VALUES(?,?,1)", (ids["a1"], rid[0]))
    admin = {"username": "admin", "is_platform_admin": True}
    names = lambda rows: sorted(r["name"] for r in rows)
    assert names(custdir.list_contacts(admin)) == ["Aaron Alpha", "Alice Alpha", "Bob Beta", "Gina Global"]
    assert names(custdir.list_contacts(admin, org=str(o1))) == ["Aaron Alpha", "Alice Alpha"]
    assert names(custdir.list_contacts(admin, org=custdir.GLOBAL)) == ["Gina Global"]
    assert names(custdir.list_contacts(admin, org=str(o1), active="1")) == ["Alice Alpha"]
    assert names(custdir.list_contacts(admin, org=str(o1), active="0")) == ["Aaron Alpha"]
    assert names(custdir.list_contacts(admin, qtext="beta")) == ["Bob Beta"]
    assert names(custdir.list_contacts(admin, qtext="ALPHA", active="1")) == ["Alice Alpha"]
    assert names(custdir.list_contacts(admin, role=rname)) == ["Alice Alpha"]
    assert names(custdir.list_contacts(admin, org=str(o2), qtext="bob", active="1", role=rname)) == []
    assert names(custdir.list_contacts(admin, qtext="' OR 1=1 --")) == []
    assert len(custdir._CONTACT_LIST_SQL) == 12


def test_v2790_siteinfo_and_selfbackup_table_counts(appmod, tmp_path):
    from app.p4 import siteinfo, selfbackup
    db = appmod
    counts = siteinfo._table_counts()
    with db.conn() as c:
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for t in names:
            assert counts[t] == c.execute('SELECT COUNT(*) FROM "' + t.replace('"', '""') + '"').fetchone()[0]
    assert selfbackup._sb_ident('we"ird') == '"we""ird"'
    assert siteinfo._si_ident("plain") == '"plain"'
    p = tmp_path / "odd.db"
    sc = sqlite3.connect(p)
    sc.execute('CREATE TABLE "odd name"(x)')
    sc.executemany('INSERT INTO "odd name" VALUES(?)', [(1,), (2,), (3,)])
    sc.commit()
    assert sc.execute(selfbackup._SB_SELECT_COUNT_FROM + selfbackup._sb_ident("odd name")).fetchone()[0] == 3
    assert len(sc.execute(selfbackup._SB_SELECT_ALL_FROM + selfbackup._sb_ident("odd name")).fetchall()) == 3
    assert [tuple(r)[1] for r in sc.execute("SELECT * FROM pragma_table_info(?)", ("odd name",))] == ["x"]
    sc.close()


def test_v2790_modules_import(appmod):
    from app.p4 import licenses, oncall, kb, tenancy, custdir, siteinfo, selfbackup
    assert all(m is not None for m in (licenses, oncall, kb, tenancy, custdir, siteinfo, selfbackup))
